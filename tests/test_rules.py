from types import SimpleNamespace

import pytest
from django import forms
from django.db import IntegrityError, transaction
from django.urls import reverse

from panoptes.accounts.models import AuditLog
from panoptes.rules.forms import RuleFilterForm
from panoptes.rules.models import (
    ExceptionKind,
    Platform,
    Rule,
    RuleStatus,
    RuleVersion,
    Severity,
    Tag,
)
from panoptes.rules.repository import (
    RuleSyncError,
    commit_rule_snapshot,
    publish_rule_version,
    update_rule_metadata,
)
from panoptes.rules.services import (
    VERSION_RETRY_ATTEMPTS,
    ArchivedRuleError,
    VersionConflict,
    archive_rule,
    create_rule,
    create_rule_version,
    restore_rule,
    set_rule_status,
    sync_rule_tags,
)
from panoptes.rules.views import TAG_SEARCH_LIMIT


@pytest.fixture
def rule(db, engineer_user):
    return Rule.objects.create(
        name="Suspicious Login",
        platform=Platform.CROWDSTRIKE,
        severity=Severity.HIGH,
        tags=["identity"],
        owner=engineer_user,
        created_by=engineer_user,
    )


@pytest.mark.django_db
def test_first_version_is_0_1_0(rule, engineer_user):
    version = create_rule_version(rule=rule, body="query", author=engineer_user)

    assert version.semver == "0.1.0"
    assert rule.latest_version == version
    assert rule.version == "0.1.0"
    assert AuditLog.objects.filter(action="rule.version_create", target_id=str(version.pk)).exists()


@pytest.mark.django_db
def test_semver_bumps(rule, engineer_user):
    versions = [
        create_rule_version(rule=rule, body="one", author=engineer_user),
        create_rule_version(rule=rule, body="two", bump="patch", author=engineer_user),
        create_rule_version(rule=rule, body="three", bump="minor", author=engineer_user),
        create_rule_version(rule=rule, body="four", bump="major", author=engineer_user),
    ]

    assert [version.semver for version in versions] == ["0.1.0", "0.1.1", "0.2.0", "1.0.0"]
    assert rule.latest_version == versions[-1]


@pytest.mark.django_db
def test_invalid_bump_is_rejected(rule, engineer_user):
    with pytest.raises(ValueError):
        create_rule_version(rule=rule, body="query", bump="banana", author=engineer_user)

    assert rule.versions.count() == 0


@pytest.mark.django_db
def test_version_is_immutable(rule, engineer_user):
    version = create_rule_version(rule=rule, body="query", author=engineer_user)
    version.body = "changed"

    with pytest.raises(ValueError):
        version.save()

    version.refresh_from_db()
    assert version.body == "query"
    with pytest.raises(ValueError):
        version.delete()


@pytest.mark.django_db
def test_exceptions_are_version_scoped_and_immutable(rule, engineer_user):
    first = create_rule_version(
        rule=rule,
        body="query",
        author=engineer_user,
        exceptions=[
            {
                "name": "Allow lab hosts",
                "kind": ExceptionKind.ALLOWLIST,
                "expression": "host=lab-*",
                "reason": "Known test infrastructure",
            }
        ],
    )
    second = create_rule_version(rule=rule, body="query v2", bump="minor", author=engineer_user)

    exception = first.exceptions.get()
    assert exception.rule_version == first
    assert second.exceptions.count() == 0

    exception.name = "changed"
    with pytest.raises(ValueError):
        exception.save()
    with pytest.raises(ValueError):
        exception.delete()


@pytest.mark.django_db
def test_create_rule_with_first_version(engineer_user):
    rule = create_rule(
        name="Brute Force",
        platform=Platform.GOOGLE_SECOPS,
        severity=Severity.CRITICAL,
        tags=["auth", "windows"],
        created_by=engineer_user,
        body="rule brute_force { ... }",
    )

    assert rule.status == RuleStatus.DRAFT
    assert rule.versions.count() == 1
    assert rule.version == "0.1.0"
    assert AuditLog.objects.filter(action="rule.create", target_id=str(rule.pk)).exists()


@pytest.mark.django_db
def test_semver_is_unique_per_rule(rule, engineer_user):
    create_rule_version(rule=rule, body="query", author=engineer_user)

    with pytest.raises(IntegrityError), transaction.atomic():
        RuleVersion.objects.create(rule=rule, major=0, minor=1, patch=0, body="duplicate")


@pytest.mark.django_db
def test_set_rule_status_audits(rule, engineer_user):
    set_rule_status(rule=rule, status=RuleStatus.PUBLISHED, actor=engineer_user)

    rule.refresh_from_db()
    assert rule.status == RuleStatus.PUBLISHED
    assert AuditLog.objects.filter(action="rule.status_change", target_id=str(rule.pk)).exists()


@pytest.mark.django_db
def test_tags_round_trip(rule):
    rule.tags = ["credential-access", "windows"]
    rule.save()
    rule.refresh_from_db()

    assert rule.tags == ["credential-access", "windows"]


@pytest.fixture
def rule_repo(settings, tmp_path):
    settings.PANOPTES_RULES_LOCAL_PATH = str(tmp_path / "rules_repo")
    settings.PANOPTES_RULES_GIT_URL = ""
    return tmp_path / "rules_repo"


@pytest.mark.django_db
def test_metadata_view_creates_new_version(rule, engineer_user, client, rule_repo):
    create_rule_version(rule=rule, body="event_simpleName=UserLogonFailed", author=engineer_user)
    client.force_login(engineer_user)

    response = client.post(
        reverse("rules:metadata", args=[rule.pk]),
        {
            "name": "Suspicious Login v2",
            "description": "Updated description",
            "severity": Severity.CRITICAL.value,
            "tags": "identity, cloud, identity",
            "bump": "minor",
            "change_summary": "Clarify metadata",
        },
    )

    assert response.status_code == 302
    rule.refresh_from_db()
    assert rule.name == "Suspicious Login v2"
    assert rule.description == "Updated description"
    assert rule.severity == Severity.CRITICAL
    assert rule.tags == ["identity", "cloud"]
    latest = rule.latest_version
    assert latest.semver == "0.2.0"
    assert latest.body == "event_simpleName=UserLogonFailed"
    assert latest.commit_sha
    assert latest.change_summary == "Clarify metadata"
    assert AuditLog.objects.filter(action="rule.metadata_update", target_id=str(rule.pk)).exists()


@pytest.mark.django_db
def test_metadata_view_noop_message(rule, engineer_user, client, rule_repo):
    create_rule_version(rule=rule, body="event_simpleName=UserLogonFailed", author=engineer_user)
    client.force_login(engineer_user)

    response = client.post(
        reverse("rules:metadata", args=[rule.pk]),
        {
            "name": rule.name,
            "description": rule.description,
            "severity": rule.severity,
            "tags": ", ".join(rule.tags),
            "bump": "patch",
            "change_summary": "",
        },
        follow=True,
    )

    assert response.status_code == 200
    assert b"No metadata changes detected" in response.content
    assert rule.versions.count() == 1


@pytest.mark.django_db
def test_metadata_view_requires_engineer(rule, viewer_user, client, rule_repo):
    client.force_login(viewer_user)

    response = client.post(
        reverse("rules:metadata", args=[rule.pk]),
        {
            "name": "Hijacked",
            "severity": Severity.HIGH.value,
            "tags": "",
            "bump": "patch",
            "change_summary": "",
        },
    )

    assert response.status_code == 403
    rule.refresh_from_db()
    assert rule.name == "Suspicious Login"
    assert rule.versions.count() == 0


@pytest.mark.django_db
def test_metadata_button_only_for_engineers(rule, viewer_user, client):
    client.force_login(viewer_user)

    response = client.get(reverse("rules:detail", args=[rule.pk]))

    assert response.status_code == 200
    assert b"Edit metadata" not in response.content


@pytest.mark.django_db
def test_create_rule_version_ignores_stale_latest(rule, engineer_user):
    first = create_rule_version(rule=rule, body="one", author=engineer_user)
    stale = Rule.objects.prefetch_related("versions").get(pk=rule.pk)
    assert stale.latest_version.pk == first.pk

    current = create_rule_version(rule=rule, body="two", author=engineer_user)
    assert current.semver == "0.1.1"

    version = create_rule_version(rule=stale, body="three", author=engineer_user)

    assert version.semver == "0.1.2"
    assert rule.versions.count() == 3


@pytest.mark.django_db
def test_create_rule_version_retries_semver_conflict(rule, engineer_user, monkeypatch):
    original_create = RuleVersion.objects.create
    attempts = []

    def flaky_create(**kwargs):
        attempts.append(kwargs["rule"].pk)
        if len(attempts) == 1:
            raise IntegrityError(
                "UNIQUE constraint failed: rules_ruleversion.rule_id, "
                "rules_ruleversion.major, rules_ruleversion.minor, rules_ruleversion.patch"
            )
        return original_create(**kwargs)

    monkeypatch.setattr(RuleVersion.objects, "create", flaky_create)

    version = create_rule_version(rule=rule, body="one", author=engineer_user)

    assert len(attempts) == 2
    assert version.semver == "0.1.0"
    assert rule.versions.count() == 1
    assert AuditLog.objects.filter(action="rule.version_create").count() == 1


@pytest.mark.django_db
def test_create_rule_version_gives_up_with_clear_conflict(rule, engineer_user, monkeypatch):
    attempts = []

    def conflicting_create(**kwargs):
        attempts.append(kwargs)
        raise IntegrityError(
            "UNIQUE constraint failed: rules_ruleversion.rule_id, "
            "rules_ruleversion.major, rules_ruleversion.minor, rules_ruleversion.patch"
        )

    monkeypatch.setattr(RuleVersion.objects, "create", conflicting_create)

    with pytest.raises(VersionConflict, match="published concurrently"):
        create_rule_version(rule=rule, body="one", author=engineer_user)

    assert len(attempts) == VERSION_RETRY_ATTEMPTS
    assert rule.versions.count() == 0
    assert AuditLog.objects.filter(action="rule.version_create").count() == 0


@pytest.mark.django_db
def test_create_rule_version_does_not_retry_explicit_versions(rule, engineer_user, monkeypatch):
    attempts = []

    def conflicting_create(**kwargs):
        attempts.append(kwargs)
        raise IntegrityError(
            "UNIQUE constraint failed: rules_ruleversion.rule_id, "
            "rules_ruleversion.major, rules_ruleversion.minor, rules_ruleversion.patch"
        )

    monkeypatch.setattr(RuleVersion.objects, "create", conflicting_create)

    with pytest.raises(IntegrityError):
        create_rule_version(rule=rule, body="one", version="1.0.0", author=engineer_user)

    assert len(attempts) == 1


@pytest.mark.django_db
def test_publish_view_displays_version_conflict(rule, engineer_user, client, monkeypatch):
    create_rule_version(rule=rule, body="one", author=engineer_user)
    client.force_login(engineer_user)

    def conflicting_publish(**kwargs):
        raise VersionConflict(
            "Another version of this rule was published concurrently. Reload the rule and try again."
        )

    monkeypatch.setattr("panoptes.rules.views.publish_rule_version", conflicting_publish)

    response = client.post(
        reverse("rules:publish", args=[rule.pk]),
        {"body": "event_simpleName=UserLogonFailed", "bump": "patch", "change_summary": ""},
    )

    assert response.status_code == 400
    assert b"published concurrently" in response.content
    assert b"Reload the rule" in response.content


@pytest.mark.django_db
def test_archive_rule_sets_status_and_audits(rule, engineer_user):
    archive_rule(rule=rule, actor=engineer_user)

    rule.refresh_from_db()
    assert rule.status == RuleStatus.ARCHIVED
    audit = AuditLog.objects.get(action="rule.archive", target_id=str(rule.pk))
    assert audit.actor == engineer_user
    assert audit.metadata["previous_status"] == RuleStatus.DRAFT.value


@pytest.mark.django_db
def test_archive_rule_is_idempotent(rule, engineer_user):
    archive_rule(rule=rule, actor=engineer_user)
    archive_rule(rule=rule, actor=engineer_user)

    assert AuditLog.objects.filter(action="rule.archive").count() == 1


@pytest.mark.django_db
def test_restore_rule_returns_to_previous_status(rule, engineer_user):
    set_rule_status(rule=rule, status=RuleStatus.PUBLISHED, actor=engineer_user)
    archive_rule(rule=rule, actor=engineer_user)

    restore_rule(rule=rule, actor=engineer_user)

    rule.refresh_from_db()
    assert rule.status == RuleStatus.PUBLISHED
    audit = AuditLog.objects.get(action="rule.restore", target_id=str(rule.pk))
    assert audit.metadata == {"status": RuleStatus.PUBLISHED.value, "previous_status": "archived"}


@pytest.mark.django_db
def test_restore_rule_defaults_to_draft_without_archive_audit(rule, engineer_user):
    Rule.objects.filter(pk=rule.pk).update(status=RuleStatus.ARCHIVED)
    archived = Rule.objects.get(pk=rule.pk)

    restore_rule(rule=archived, actor=engineer_user)

    archived.refresh_from_db()
    assert archived.status == RuleStatus.DRAFT


@pytest.mark.django_db
def test_archived_rule_cannot_be_published(rule, engineer_user, rule_repo):
    create_rule_version(rule=rule, body="event_simpleName=UserLogonFailed", author=engineer_user)
    archive_rule(rule=rule, actor=engineer_user)

    with pytest.raises(ArchivedRuleError, match="Restore the rule first"):
        publish_rule_version(rule=rule, body="event_simpleName=UserLogonFailed")

    assert rule.versions.count() == 1


@pytest.mark.django_db
def test_archived_rule_metadata_is_blocked(rule, engineer_user):
    archive_rule(rule=rule, actor=engineer_user)

    with pytest.raises(ArchivedRuleError, match="Restore the rule first"):
        update_rule_metadata(rule=rule, name="Renamed")

    rule.refresh_from_db()
    assert rule.name == "Suspicious Login"


@pytest.mark.django_db
def test_archive_view_sets_status(rule, engineer_user, client):
    client.force_login(engineer_user)

    response = client.post(reverse("rules:archive", args=[rule.pk]))

    assert response.status_code == 302
    rule.refresh_from_db()
    assert rule.status == RuleStatus.ARCHIVED
    assert AuditLog.objects.filter(action="rule.archive", target_id=str(rule.pk)).exists()


@pytest.mark.django_db
def test_archive_view_requires_engineer(rule, viewer_user, client):
    client.force_login(viewer_user)

    response = client.post(reverse("rules:archive", args=[rule.pk]))

    assert response.status_code == 403
    rule.refresh_from_db()
    assert rule.status == RuleStatus.DRAFT


@pytest.mark.django_db
def test_restore_view_restores_rule(rule, engineer_user, client):
    set_rule_status(rule=rule, status=RuleStatus.PUBLISHED, actor=engineer_user)
    archive_rule(rule=rule, actor=engineer_user)
    client.force_login(engineer_user)

    response = client.post(reverse("rules:restore", args=[rule.pk]))

    assert response.status_code == 302
    rule.refresh_from_db()
    assert rule.status == RuleStatus.PUBLISHED
    assert AuditLog.objects.filter(action="rule.restore", target_id=str(rule.pk)).exists()


@pytest.mark.django_db
def test_archived_rule_detail_is_read_only(rule, engineer_user, client):
    archive_rule(rule=rule, actor=engineer_user)
    client.force_login(engineer_user)

    response = client.get(reverse("rules:detail", args=[rule.pk]))

    assert response.status_code == 200
    assert b"archived and read-only" in response.content
    assert b"Restore" in response.content
    assert b"Edit metadata" not in response.content
    assert b"Publish new version" not in response.content
    assert response.context["is_archived"] is True
    assert response.context["can_publish"] is False


@pytest.mark.django_db
def test_active_rule_detail_offers_archive(rule, engineer_user, client):
    client.force_login(engineer_user)

    response = client.get(reverse("rules:detail", args=[rule.pk]))

    assert b"Archive" in response.content
    assert b"Restore" not in response.content


@pytest.mark.django_db
def test_archived_publish_view_shows_blocked_message(rule, engineer_user, client):
    create_rule_version(rule=rule, body="event_simpleName=UserLogonFailed", author=engineer_user)
    archive_rule(rule=rule, actor=engineer_user)
    client.force_login(engineer_user)

    response = client.post(
        reverse("rules:publish", args=[rule.pk]),
        {"body": "event_simpleName=UserLogonFailed", "bump": "patch", "change_summary": ""},
        follow=True,
    )

    assert response.status_code == 200
    assert b"Archived rules cannot be published" in response.content
    assert rule.versions.count() == 1


@pytest.mark.django_db
def test_rule_list_hides_archived_by_default(rule, engineer_user, client):
    archived = Rule.objects.create(
        name="Retired Detection",
        platform=Platform.CROWDSTRIKE,
        severity=Severity.LOW,
        status=RuleStatus.ARCHIVED,
        created_by=engineer_user,
    )
    client.force_login(engineer_user)

    response = client.get(reverse("rules:list"))
    assert b"Suspicious Login" in response.content
    assert b"Retired Detection" not in response.content

    response = client.get(reverse("rules:list"), {"status": RuleStatus.ARCHIVED.value})
    assert b"Retired Detection" in response.content
    assert b"Suspicious Login" not in response.content
    assert archived.status == RuleStatus.ARCHIVED


@pytest.mark.django_db
def test_tags_are_normalized_and_indexed(engineer_user):
    rule = create_rule(
        name="Tagged Rule",
        platform=Platform.CROWDSTRIKE,
        tags=["Identity", " cloud ", "identity", "Multi   Word"],
        created_by=engineer_user,
    )

    assert rule.tags == ["identity", "cloud", "multi word"]
    assert set(rule.tag_links.values_list("name", flat=True)) == {
        "identity",
        "cloud",
        "multi word",
    }
    assert Tag.objects.filter(name__in=["identity", "cloud", "multi word"]).count() == 3


@pytest.mark.django_db
def test_saving_rule_resyncs_tags(rule):
    rule.tags = ["Ops", " ops ", "Cloud"]
    rule.save()

    assert rule.tags == ["ops", "cloud"]
    assert set(rule.tag_links.values_list("name", flat=True)) == {"ops", "cloud"}

    rule.tags = ["cloud"]
    rule.save(update_fields=["tags", "updated_at"])

    assert set(rule.tag_links.values_list("name", flat=True)) == {"cloud"}


@pytest.mark.django_db
def test_queryset_update_normalizes_and_reindexes_tags(rule):
    Rule.objects.filter(pk=rule.pk).update(tags=["Cloud ", "cloud", "Ops"])

    rule.refresh_from_db()
    assert rule.tags == ["cloud", "ops"]
    assert set(rule.tag_links.values_list("name", flat=True)) == {"cloud", "ops"}


@pytest.mark.django_db
def test_queryset_bulk_update_normalizes_and_reindexes_tags(rule, engineer_user):
    other = create_rule(
        name="Other Rule",
        platform=Platform.CROWDSTRIKE,
        tags=["old-tag"],
        created_by=engineer_user,
    )
    rule.tags = ["Cloud ", "cloud", "Ops"]
    other.tags = ["Identity", "identity", "Runtime"]
    updated = Rule.objects.bulk_update([rule, other], ["tags"])

    assert updated == 2
    rule.refresh_from_db()
    other.refresh_from_db()
    assert rule.tags == ["cloud", "ops"]
    assert other.tags == ["identity", "runtime"]
    assert set(rule.tag_links.values_list("name", flat=True)) == {"cloud", "ops"}
    assert set(other.tag_links.values_list("name", flat=True)) == {"identity", "runtime"}


@pytest.mark.django_db
def test_queryset_bulk_create_normalizes_and_indexes_tags():
    created = Rule.objects.bulk_create(
        [
            Rule(
                name="Bulk Rule",
                platform=Platform.CROWDSTRIKE,
                tags=["Cloud ", "cloud", "Ops"],
            )
        ]
    )

    rule = created[0]
    assert rule.tags == ["cloud", "ops"]
    assert set(rule.tag_links.values_list("name", flat=True)) == {"cloud", "ops"}


@pytest.mark.django_db
def test_sync_rule_tags_repairs_after_raw_bulk_update(rule):
    Rule._base_manager.filter(pk=rule.pk).update(tags=["Legacy ", "legacy", "Ops"])
    stale = Rule.objects.get(pk=rule.pk)
    assert stale.tags == ["Legacy ", "legacy", "Ops"]

    sync_rule_tags(stale)

    stale.refresh_from_db()
    assert stale.tags == ["legacy", "ops"]
    assert set(stale.tag_links.values_list("name", flat=True)) == {"legacy", "ops"}


@pytest.mark.django_db
def test_metadata_update_resyncs_tags(rule, engineer_user, rule_repo):
    create_rule_version(rule=rule, body="event_simpleName=UserLogonFailed", author=engineer_user)

    update_rule_metadata(
        rule=rule,
        tags=["New Tag", "NEW TAG", "identity"],
        repo_path=rule_repo,
    )

    rule.refresh_from_db()
    assert rule.tags == ["new tag", "identity"]
    assert set(rule.tag_links.values_list("name", flat=True)) == {"new tag", "identity"}


@pytest.mark.django_db
def test_catalog_filters_by_tag(rule, engineer_user, client):
    other = create_rule(
        name="Cloud Rule",
        platform=Platform.CROWDSTRIKE,
        tags=["cloud"],
        created_by=engineer_user,
    )
    rule.tags = ["identity"]
    rule.save(update_fields=["tags", "updated_at"])
    client.force_login(engineer_user)

    response = client.get(reverse("rules:list"), {"tag": "identity"})

    assert response.status_code == 200
    assert b"Suspicious Login" in response.content
    assert b"Cloud Rule" not in response.content
    assert response.context["rules"].get() == rule

    option = b'<option value="identity"'
    assert option in response.content
    assert other.tag_links.filter(name="cloud").exists()


@pytest.mark.django_db
def test_filter_form_does_not_preload_tags(django_assert_num_queries):
    Tag.objects.create(name="identity")

    with django_assert_num_queries(0):
        form = RuleFilterForm()

    assert isinstance(form.fields["tag"].widget, forms.TextInput)
    assert form.fields["tag"].widget.attrs["list"] == "tag-options"


@pytest.mark.django_db
def test_tag_search_endpoint_returns_filtered_limited_tags(engineer_user, client):
    Tag.objects.bulk_create(
        [Tag(name=f"cloud-{index:02d}") for index in range(25)] + [Tag(name="identity")]
    )
    client.force_login(engineer_user)

    response = client.get(reverse("rules:tag_search"), {"q": "cloud"})

    assert response.status_code == 200
    results = response.json()["results"]
    assert len(results) == TAG_SEARCH_LIMIT
    assert results == [f"cloud-{index:02d}" for index in range(TAG_SEARCH_LIMIT)]
    assert "identity" not in results


@pytest.mark.django_db
def test_tag_search_requires_login(client):
    response = client.get(reverse("rules:tag_search"), {"q": "cloud"})

    assert response.status_code == 302
    assert reverse("accounts:login") in response.url


@pytest.mark.django_db
def test_catalog_uses_tag_autocomplete_with_noscript_fallback(rule, engineer_user, client):
    other = Tag.objects.create(name="cloud")
    rule.tags = ["identity"]
    rule.save(update_fields=["tags", "updated_at"])
    client.force_login(engineer_user)

    response = client.get(reverse("rules:list"))

    content = response.content
    assert b'list="tag-options"' in content
    assert b'<datalist id="tag-options">' in content
    assert b"<noscript>" in content
    assert b'id="id_tag_fallback"' in content
    assert b'<option value="cloud"' in content
    assert f'data-tag-search-url="{reverse("rules:tag_search")}"'.encode() in content
    assert other.name == "cloud"


@pytest.mark.django_db
def test_catalog_filters_by_normalized_tag_input(rule, engineer_user, client):
    rule.tags = ["identity"]
    rule.save(update_fields=["tags", "updated_at"])
    client.force_login(engineer_user)

    response = client.get(reverse("rules:list"), {"tag": " Identity "})

    assert response.status_code == 200
    assert response.context["rules"].get() == rule


@pytest.mark.django_db
def test_catalog_search_matches_tags(rule, engineer_user, client):
    rule.tags = ["lateral movement"]
    rule.save(update_fields=["tags", "updated_at"])
    client.force_login(engineer_user)

    response = client.get(reverse("rules:list"), {"q": "lateral"})

    assert b"Suspicious Login" in response.content


@pytest.mark.django_db
def test_sync_button_only_visible_to_engineers(client, viewer_user, engineer_user):
    client.force_login(viewer_user)
    viewer_content = client.get(reverse("rules:list")).content.decode()
    assert "Sync from Git" not in viewer_content

    client.force_login(engineer_user)
    engineer_content = client.get(reverse("rules:list")).content.decode()
    assert "Sync from Git" in engineer_content
    assert reverse("rules:sync") in engineer_content


@pytest.mark.django_db
def test_sync_view_requires_engineer(client, viewer_user, monkeypatch):
    calls = []

    def fake_sync(**kwargs):
        calls.append(kwargs)
        return SimpleNamespace(
            created=[], updated=[], archived=[], adopted_commits=[], orphaned_commits=[], errors=[]
        )

    monkeypatch.setattr("panoptes.rules.views.sync_rules", fake_sync)
    client.force_login(viewer_user)

    response = client.post(reverse("rules:sync"))

    assert response.status_code == 403
    assert calls == []


@pytest.mark.django_db
def test_sync_view_runs_sync_and_audits(client, engineer_user, monkeypatch):
    result = SimpleNamespace(
        created=["a"],
        updated=["b"],
        archived=["c"],
        adopted_commits=["d"],
        orphaned_commits=["e"],
        errors=[],
    )
    calls = []

    def fake_sync(**kwargs):
        calls.append(kwargs)
        return result

    monkeypatch.setattr("panoptes.rules.views.sync_rules", fake_sync)
    client.force_login(engineer_user)

    response = client.post(reverse("rules:sync"), follow=True)

    assert response.status_code == 200
    content = response.content.decode()
    assert "Git sync complete: 1 created, 1 updated, 1 archived" in content
    assert "1 reconciled" in content
    assert "1 orphaned" in content
    assert calls == [{"actor": engineer_user}]
    audit = AuditLog.objects.get(action="rule.sync_git")
    assert audit.actor == engineer_user
    assert audit.metadata == {
        "status": "success",
        "created": 1,
        "updated": 1,
        "archived": 1,
        "reconciled": 1,
        "orphaned": 1,
        "errors": 0,
    }


@pytest.mark.django_db
def test_sync_view_reports_errors_and_audits_failure(client, engineer_user, monkeypatch):
    def fake_sync(**kwargs):
        raise RuleSyncError("Git fetch failed")

    monkeypatch.setattr("panoptes.rules.views.sync_rules", fake_sync)
    client.force_login(engineer_user)

    response = client.post(reverse("rules:sync"), follow=True)

    assert response.status_code == 200
    assert "Git sync failed: Git fetch failed" in response.content.decode()
    audit = AuditLog.objects.get(action="rule.sync_git")
    assert audit.actor == engineer_user
    assert audit.metadata == {"status": "error", "error_type": "RuleSyncError"}


@pytest.mark.django_db
def test_rule_detail_and_diff_surface_orphaned_commit(rule, engineer_user, client, rule_repo):
    publish_rule_version(
        rule=rule,
        body="event_simpleName=UserLogonFailed",
        repo_path=rule_repo,
    )
    orphan_sha = commit_rule_snapshot(
        rule=rule,
        semver="0.2.0",
        body="event_simpleName=UserLogonFailed AND x=1",
        change_summary="Orphaned tune",
        repo_path=rule_repo,
    )
    client.force_login(engineer_user)

    response = client.get(reverse("rules:detail", args=[rule.pk]))

    content = response.content.decode()
    assert response.status_code == 200
    assert "Orphaned commits" in content
    assert orphan_sha[:12] in content
    assert "v0.2.0" in content
    assert "Commit is not indexed as a rule version" in content
    assert reverse("rules:orphan", args=[rule.pk, orphan_sha]) in content

    orphan_response = client.get(reverse("rules:orphan", args=[rule.pk, orphan_sha]))

    assert orphan_response.status_code == 200
    orphan_content = orphan_response.content.decode()
    assert "Orphaned commit" in orphan_content
    assert "Commit is not indexed as a rule version" in orphan_content
    assert "x=1" in orphan_content
    assert "v0.1.0" in orphan_content


@pytest.mark.django_db
def test_orphan_diff_unknown_sha_is_404(rule, engineer_user, client, rule_repo):
    client.force_login(engineer_user)

    response = client.get(reverse("rules:orphan", args=[rule.pk, "deadbeef"]))

    assert response.status_code == 404
