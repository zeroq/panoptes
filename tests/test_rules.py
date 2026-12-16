import pytest
from django.db import IntegrityError, transaction
from django.urls import reverse

from panoptes.accounts.models import AuditLog
from panoptes.rules.models import (
    ExceptionKind,
    Platform,
    Rule,
    RuleStatus,
    RuleVersion,
    Severity,
)
from panoptes.rules.services import create_rule, create_rule_version, set_rule_status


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
