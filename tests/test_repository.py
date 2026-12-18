import subprocess
import uuid
from io import StringIO

import pytest
import yaml
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.db import OperationalError
from django.utils.text import slugify

from panoptes.accounts.models import AuditLog
from panoptes.rules import repository
from panoptes.rules.models import Platform, Rule, RuleStatus, RuleVersion, Severity
from panoptes.rules.repository import (
    RuleSyncError,
    commit_rule_snapshot,
    orphaned_commits_for_rule,
    publish_rule_version,
    reconcile_git_versions,
    sync_rules,
    update_rule_metadata,
)
from panoptes.rules.services import (
    VersionConflict,
    archive_rule,
    create_rule,
    create_rule_version,
)

pytestmark = pytest.mark.django_db


def _git(repo, *args):
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    )


def _commit(repo, message="update", *, email="test@example.com", name="Test"):
    identity = ["-c", f"user.name={name}", "-c", f"user.email={email}"]
    _git(repo, *identity, "add", "-A")
    _git(repo, *identity, "commit", "-m", message)


def _head(repo):
    return _git(repo, "rev-parse", "HEAD").stdout.strip()


@pytest.fixture
def rules_repo(tmp_path):
    repo = tmp_path / "rules_repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    return repo


def write_rule(
    repo,
    *,
    name="Suspicious Login",
    platform="crowdstrike",
    body="event_simpleName=UserLogonFailed",
    version=None,
    severity="high",
    tags=None,
    exceptions=None,
    query_file="query.cql",
    extra=None,
):
    rule_dir = repo / "rules" / platform / slugify(name)
    rule_dir.mkdir(parents=True, exist_ok=True)
    data = {
        "name": name,
        "platform": platform,
        "severity": severity,
        "tags": tags or [],
        "query_file": query_file,
    }
    if version is not None:
        data["version"] = version
    if exceptions is not None:
        data["exceptions"] = exceptions
    if extra:
        data.update(extra)
    metadata_path = rule_dir / "rule.yaml"
    metadata_path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    if body is not None:
        (rule_dir / query_file).write_text(body, encoding="utf-8")
    return metadata_path


def test_sync_creates_rule_and_version(rules_repo):
    metadata_path = write_rule(rules_repo)
    _commit(rules_repo)
    sha = _head(rules_repo)

    result = sync_rules(repo_path=rules_repo, pull=False)

    assert result.created == [str(metadata_path)]
    rule = Rule.objects.get(name="Suspicious Login")
    assert rule.platform == Platform.CROWDSTRIKE
    assert rule.severity == Severity.HIGH
    version = rule.latest_version
    assert version.semver == "0.1.0"
    assert version.body == "event_simpleName=UserLogonFailed"
    assert version.commit_sha == sha
    assert AuditLog.objects.filter(action="rule.create", target_id=str(rule.pk)).exists()
    assert AuditLog.objects.filter(action="rule.version_create", target_id=str(version.pk)).exists()


def test_sync_is_idempotent(rules_repo):
    metadata_path = write_rule(rules_repo)
    _commit(rules_repo)

    sync_rules(repo_path=rules_repo, pull=False)
    second = sync_rules(repo_path=rules_repo, pull=False)

    assert second.skipped == [str(metadata_path)]
    rule = Rule.objects.get(name="Suspicious Login")
    assert rule.versions.count() == 1


def test_sync_bumps_patch_when_query_changes(rules_repo):
    write_rule(rules_repo)
    _commit(rules_repo, "initial")
    sync_rules(repo_path=rules_repo, pull=False)

    write_rule(rules_repo, body="event_simpleName=UserLogonFailed AND count > 5")
    _commit(rules_repo, "tune")
    result = sync_rules(repo_path=rules_repo, pull=False)

    assert len(result.updated) == 1
    rule = Rule.objects.get(name="Suspicious Login")
    assert rule.versions.count() == 2
    assert rule.latest_version.semver == "0.1.1"
    assert "count > 5" in rule.latest_version.body


def test_sync_uses_explicit_version(rules_repo):
    write_rule(rules_repo, version="1.2.3")
    _commit(rules_repo)

    sync_rules(repo_path=rules_repo, pull=False)

    version = Rule.objects.get(name="Suspicious Login").latest_version
    assert version.semver == "1.2.3"


def test_sync_rejects_version_downgrade(rules_repo):
    write_rule(rules_repo, version="1.0.0")
    _commit(rules_repo, "initial")
    sync_rules(repo_path=rules_repo, pull=False)

    write_rule(rules_repo, version="0.9.0", body="changed query")
    _commit(rules_repo, "bad downgrade")
    result = sync_rules(repo_path=rules_repo, pull=False)

    assert len(result.errors) == 1
    assert "must be greater" in result.errors[0]
    rule = Rule.objects.get(name="Suspicious Login")
    assert rule.versions.count() == 1
    assert rule.latest_version.semver == "1.0.0"


def test_query_file_cannot_escape_repository(rules_repo):
    write_rule(rules_repo, query_file="../../../../outside.cql", body=None)
    _commit(rules_repo)

    result = sync_rules(repo_path=rules_repo, pull=False)

    assert len(result.errors) == 1
    assert "escapes repository" in result.errors[0]
    assert Rule.objects.count() == 0


def test_invalid_metadata_is_reported(rules_repo):
    metadata_path = rules_repo / "rules" / "broken" / "rule.yaml"
    metadata_path.parent.mkdir(parents=True)
    metadata_path.write_text("name: Missing Platform\n", encoding="utf-8")
    _commit(rules_repo)

    result = sync_rules(repo_path=rules_repo, pull=False)

    assert len(result.errors) == 1
    assert "requires name and platform" in result.errors[0]
    assert Rule.objects.count() == 0


def test_sync_maps_owner(rules_repo, engineer_user):
    write_rule(rules_repo, extra={"owner": "engineer"})
    _commit(rules_repo)

    sync_rules(repo_path=rules_repo, pull=False)

    rule = Rule.objects.get(name="Suspicious Login")
    assert rule.owner == engineer_user


def test_publish_rule_version_commits_to_git(rules_repo):
    rule = create_rule(
        name="Wiz Process Rule",
        platform=Platform.WIZ_DEFEND,
        severity=Severity.HIGH,
    )

    version = publish_rule_version(
        rule=rule,
        body="process.name = 'curl'",
        repo_path=rules_repo,
        change_summary="Initial publish",
    )

    assert version.semver == "0.1.0"
    assert version.commit_sha == _head(rules_repo)
    metadata_path = rules_repo / "rules" / "wiz_defend" / str(rule.pk) / "rule.yaml"
    assert metadata_path.exists()
    data = yaml.safe_load(metadata_path.read_text(encoding="utf-8"))
    assert data["id"] == str(rule.pk)
    assert data["version"] == "0.1.0"
    assert data["query_file"] == "query.cql"

    second = publish_rule_version(
        rule=rule,
        body="process.name = 'wget'",
        bump="minor",
        repo_path=rules_repo,
    )

    assert second.semver == "0.2.0"
    assert second.commit_sha == _head(rules_repo)
    assert second.commit_sha != version.commit_sha
    assert rule.versions.count() == 2


def test_sync_command_reports_summary(rules_repo):
    write_rule(rules_repo)
    _commit(rules_repo)

    stdout = StringIO()
    call_command(
        "panoptes_sync_git",
        repo_path=str(rules_repo),
        no_pull=True,
        stdout=stdout,
    )

    output = stdout.getvalue()
    assert "created: 1" in output
    assert "updated: 0" in output
    assert Rule.objects.count() == 1


def test_update_rule_metadata_creates_version_and_commit(rules_repo, engineer_user):
    rule = create_rule(
        name="Wiz Process Rule",
        platform=Platform.WIZ_DEFEND,
        severity=Severity.HIGH,
        description="Original description",
        tags=["cloud"],
    )
    first = publish_rule_version(
        rule=rule,
        body="process.name = 'curl'",
        repo_path=rules_repo,
        author=engineer_user,
    )

    version = update_rule_metadata(
        rule=rule,
        name="Wiz Process Rule v2",
        description="Updated description",
        severity=Severity.CRITICAL,
        tags=["cloud", "identity", "cloud"],
        bump="minor",
        author=engineer_user,
        change_summary="Clarify metadata",
        repo_path=rules_repo,
    )

    assert version.semver == "0.2.0"
    assert version.commit_sha == _head(rules_repo)
    assert version.commit_sha != first.commit_sha
    assert version.body == first.body

    rule.refresh_from_db()
    assert rule.name == "Wiz Process Rule v2"
    assert rule.description == "Updated description"
    assert rule.severity == Severity.CRITICAL
    assert rule.tags == ["cloud", "identity"]
    assert rule.latest_version.pk == version.pk

    metadata_path = rules_repo / "rules" / "wiz_defend" / str(rule.pk) / "rule.yaml"
    data = yaml.safe_load(metadata_path.read_text(encoding="utf-8"))
    assert data["name"] == "Wiz Process Rule v2"
    assert data["severity"] == "critical"
    assert data["tags"] == ["cloud", "identity"]
    assert data["version"] == "0.2.0"

    audit = AuditLog.objects.get(action="rule.metadata_update", target_id=str(rule.pk))
    assert audit.actor == engineer_user
    assert audit.metadata["version"] == "0.2.0"
    assert sorted(audit.metadata["changed"]) == ["description", "name", "severity", "tags"]


def test_update_rule_metadata_without_changes_returns_latest(rules_repo):
    rule = create_rule(name="Static Rule", platform=Platform.WIZ_DEFEND)
    first = publish_rule_version(rule=rule, body="process.name = 'curl'", repo_path=rules_repo)
    head = _head(rules_repo)

    version = update_rule_metadata(
        rule=rule,
        name=rule.name,
        description=rule.description,
        severity=rule.severity,
        tags=list(rule.tags),
        repo_path=rules_repo,
    )

    assert version.pk == first.pk
    assert rule.versions.count() == 1
    assert _head(rules_repo) == head
    assert AuditLog.objects.filter(action="rule.metadata_update").count() == 0


def test_update_rule_metadata_requires_an_initial_version(rules_repo):
    rule = create_rule(name="Unpublished", platform=Platform.WIZ_DEFEND)

    with pytest.raises(VersionConflict):
        update_rule_metadata(rule=rule, name="Renamed", repo_path=rules_repo)

    rule.refresh_from_db()
    assert rule.name == "Unpublished"


def test_update_rule_metadata_rejects_invalid_severity(rules_repo):
    rule = create_rule(name="Static Rule", platform=Platform.WIZ_DEFEND)
    publish_rule_version(rule=rule, body="process.name = 'curl'", repo_path=rules_repo)

    with pytest.raises(ValueError):
        update_rule_metadata(rule=rule, severity="banana", repo_path=rules_repo)

    rule.refresh_from_db()
    assert rule.severity == Severity.MEDIUM
    assert rule.versions.count() == 1


def test_publish_rule_version_retries_after_conflict(rules_repo, monkeypatch):
    rule = create_rule(name="Retry Rule", platform=Platform.WIZ_DEFEND)
    original_create = create_rule_version
    attempts = []

    def flaky_create(**kwargs):
        attempts.append(kwargs["version"])
        if len(attempts) == 1:
            raise VersionConflict("simulated concurrent publish")
        return original_create(**kwargs)

    monkeypatch.setattr("panoptes.rules.repository.create_rule_version", flaky_create)

    version = publish_rule_version(
        rule=rule,
        body="process.name = 'curl'",
        repo_path=rules_repo,
    )

    assert attempts == ["0.1.0", "0.1.0"]
    assert version.semver == "0.1.0"
    assert version.commit_sha == _head(rules_repo)
    assert rule.versions.count() == 1


def test_update_rule_metadata_retries_after_conflict(rules_repo, monkeypatch):
    rule = create_rule(name="Retry Metadata", platform=Platform.WIZ_DEFEND)
    publish_rule_version(rule=rule, body="process.name = 'curl'", repo_path=rules_repo)
    original_create = create_rule_version
    attempts = []

    def flaky_create(**kwargs):
        attempts.append(kwargs["version"])
        if len(attempts) == 1:
            raise VersionConflict("simulated concurrent publish")
        return original_create(**kwargs)

    monkeypatch.setattr("panoptes.rules.repository.create_rule_version", flaky_create)

    version = update_rule_metadata(
        rule=rule,
        name="Retry Metadata v2",
        repo_path=rules_repo,
    )

    assert attempts == ["0.1.1", "0.1.1"]
    assert version.semver == "0.1.1"
    assert version.commit_sha == _head(rules_repo)
    rule.refresh_from_db()
    assert rule.name == "Retry Metadata v2"
    assert rule.versions.count() == 2
    assert AuditLog.objects.filter(action="rule.metadata_update").count() == 1


def test_update_rule_metadata_recomputes_semver_after_concurrent_publish(rules_repo, monkeypatch):
    rule = create_rule(name="Concurrent Metadata", platform=Platform.WIZ_DEFEND)
    publish_rule_version(rule=rule, body="process.name = 'curl'", repo_path=rules_repo)
    original_create = create_rule_version
    original_lock = repository.lock_rule
    lock_calls = []
    attempts = []

    def flaky_lock(target):
        lock_calls.append(target.pk)
        if len(lock_calls) == 2:
            original_create(
                rule=rule,
                body="process.name = 'concurrent'",
                version="0.2.0",
            )
        return original_lock(target)

    def flaky_create(**kwargs):
        attempts.append(kwargs["version"])
        if len(attempts) == 1:
            raise VersionConflict("simulated concurrent publish")
        return original_create(**kwargs)

    monkeypatch.setattr("panoptes.rules.repository.lock_rule", flaky_lock)
    monkeypatch.setattr("panoptes.rules.repository.create_rule_version", flaky_create)

    version = update_rule_metadata(
        rule=rule,
        name="Concurrent Metadata v2",
        bump="minor",
        repo_path=rules_repo,
    )

    assert attempts == ["0.2.0", "0.3.0"]
    assert version.semver == "0.3.0"
    rule.refresh_from_db()
    assert rule.name == "Concurrent Metadata v2"
    assert sorted(rule.versions.values_list("major", "minor", "patch")) == [
        (0, 1, 0),
        (0, 2, 0),
        (0, 3, 0),
    ]
    audit = AuditLog.objects.get(action="rule.metadata_update")
    assert audit.metadata["version"] == "0.3.0"


def test_update_rule_metadata_gives_up_after_conflicts(rules_repo, monkeypatch):
    rule = create_rule(name="Conflicted Metadata", platform=Platform.WIZ_DEFEND)
    publish_rule_version(rule=rule, body="process.name = 'curl'", repo_path=rules_repo)
    attempts = []

    def conflicting_create(**kwargs):
        attempts.append(kwargs["version"])
        raise VersionConflict("simulated concurrent publish")

    monkeypatch.setattr("panoptes.rules.repository.create_rule_version", conflicting_create)

    with pytest.raises(VersionConflict, match="published concurrently"):
        update_rule_metadata(rule=rule, name="Renamed", repo_path=rules_repo)

    assert len(attempts) == 5
    rule.refresh_from_db()
    assert rule.name == "Conflicted Metadata"
    assert rule.versions.count() == 1
    assert AuditLog.objects.filter(action="rule.metadata_update").count() == 0


def test_update_rule_metadata_retries_after_database_lock(rules_repo, monkeypatch):
    rule = create_rule(name="Locked Metadata", platform=Platform.WIZ_DEFEND)
    publish_rule_version(rule=rule, body="process.name = 'curl'", repo_path=rules_repo)
    original_create = create_rule_version
    attempts = []
    monkeypatch.setattr("panoptes.rules.repository.conflict_backoff", lambda attempt: None)

    def locked_create(**kwargs):
        attempts.append(kwargs["version"])
        if len(attempts) == 1:
            raise OperationalError("database is locked")
        return original_create(**kwargs)

    monkeypatch.setattr("panoptes.rules.repository.create_rule_version", locked_create)

    version = update_rule_metadata(rule=rule, name="Locked Metadata v2", repo_path=rules_repo)

    assert attempts == ["0.1.1", "0.1.1"]
    assert version.semver == "0.1.1"
    assert rule.versions.count() == 2


def test_sync_normalizes_and_indexes_tags(rules_repo):
    write_rule(rules_repo, tags=["Identity", " cloud ", "identity"])
    _commit(rules_repo)

    sync_rules(repo_path=rules_repo, pull=False)

    rule = Rule.objects.get(name="Suspicious Login")
    assert rule.tags == ["identity", "cloud"]
    assert set(rule.tag_links.values_list("name", flat=True)) == {"identity", "cloud"}


def test_sync_archives_rule_removed_from_git(rules_repo, engineer_user):
    metadata_path = write_rule(rules_repo)
    _commit(rules_repo)
    sync_rules(repo_path=rules_repo, pull=False)

    rule = Rule.objects.get(name="Suspicious Login")
    assert rule.status == RuleStatus.DRAFT

    # Remove the rule file from Git
    metadata_path.unlink()
    (metadata_path.parent / "query.cql").unlink()
    _commit(rules_repo, "delete rule")

    result = sync_rules(repo_path=rules_repo, pull=False)

    rule.refresh_from_db()
    assert rule.status == RuleStatus.ARCHIVED
    assert result.archived == [str(rule.pk)]
    assert AuditLog.objects.filter(action="rule.archive", target_id=str(rule.pk)).exists()


def test_sync_does_not_rearchive(rules_repo):
    metadata_path = write_rule(rules_repo)
    _commit(rules_repo)
    sync_rules(repo_path=rules_repo, pull=False)

    rule = Rule.objects.get(name="Suspicious Login")
    archive_rule(rule=rule, actor=None)

    # Remove the file again; rule already archived, nothing changes
    metadata_path.unlink()
    (metadata_path.parent / "query.cql").unlink()
    _commit(rules_repo, "delete rule again")

    result = sync_rules(repo_path=rules_repo, pull=False)

    assert result.archived == []
    assert AuditLog.objects.filter(action="rule.archive").count() == 1


def test_sync_restores_rule_when_file_reappears(rules_repo):
    metadata_path = write_rule(rules_repo)
    _commit(rules_repo)
    sync_rules(repo_path=rules_repo, pull=False)

    rule = Rule.objects.get(name="Suspicious Login")

    metadata_path.unlink()
    (metadata_path.parent / "query.cql").unlink()
    _commit(rules_repo, "delete rule")
    sync_rules(repo_path=rules_repo, pull=False)
    assert Rule.objects.get(pk=rule.pk).status == RuleStatus.ARCHIVED

    write_rule(rules_repo)
    _commit(rules_repo, "restore file")

    result = sync_rules(repo_path=rules_repo, pull=False)

    rule.refresh_from_db()
    assert rule.status == RuleStatus.DRAFT
    assert result.updated == [str(metadata_path)]
    assert rule.pk not in [str(pk) for pk in result.archived]
    assert AuditLog.objects.filter(action="rule.restore", target_id=str(rule.pk)).exists()
    assert not AuditLog.objects.filter(action="rule.status_change", target_id=str(rule.pk)).exists()


def test_sync_restore_preserves_pre_archive_status(rules_repo, engineer_user):
    metadata_path = write_rule(rules_repo, severity="critical")
    _commit(rules_repo)
    sync_rules(repo_path=rules_repo, pull=False)
    rule = Rule.objects.get(name="Suspicious Login")
    rule.status = RuleStatus.PUBLISHED
    rule.save(update_fields=["status"])

    metadata_path.unlink()
    (metadata_path.parent / "query.cql").unlink()
    _commit(rules_repo, "delete rule")
    sync_rules(repo_path=rules_repo, pull=False)
    assert Rule.objects.get(pk=rule.pk).status == RuleStatus.ARCHIVED

    # The reappearing rule.yaml has no status (so sync sees draft), but the
    # pre-archive published status must be restored instead of demoting it.
    write_rule(rules_repo)
    _commit(rules_repo, "restore file")

    result = sync_rules(repo_path=rules_repo, pull=False)

    rule.refresh_from_db()
    assert rule.status == RuleStatus.PUBLISHED
    assert result.updated == [str(metadata_path)]
    restore = AuditLog.objects.get(action="rule.restore", target_id=str(rule.pk))
    assert restore.metadata["status"] == RuleStatus.PUBLISHED.value
    assert not AuditLog.objects.filter(action="rule.status_change", target_id=str(rule.pk)).exists()


def test_sync_restore_skips_when_dry_run(rules_repo):
    metadata_path = write_rule(rules_repo)
    _commit(rules_repo)
    sync_rules(repo_path=rules_repo, pull=False)
    rule = Rule.objects.get(name="Suspicious Login")

    metadata_path.unlink()
    (metadata_path.parent / "query.cql").unlink()
    _commit(rules_repo, "delete rule")
    sync_rules(repo_path=rules_repo, pull=False)

    write_rule(rules_repo)
    _commit(rules_repo, "restore file")
    dry_run = sync_rules(repo_path=rules_repo, pull=False, dry_run=True)

    assert dry_run.updated == [str(metadata_path)]
    assert Rule.objects.get(pk=rule.pk).status == RuleStatus.ARCHIVED


def test_sync_does_not_unarchive_rule_archived_while_still_in_git(rules_repo, engineer_user):
    metadata_path = write_rule(rules_repo)
    _commit(rules_repo)
    sync_rules(repo_path=rules_repo, pull=False)
    rule = Rule.objects.get(name="Suspicious Login")
    archive_rule(rule=rule, actor=engineer_user)

    result = sync_rules(repo_path=rules_repo, pull=False)

    rule.refresh_from_db()
    assert rule.status == RuleStatus.ARCHIVED
    assert result.skipped_archived_statuses == [str(metadata_path)]
    assert result.updated == []
    assert not AuditLog.objects.filter(
        action="rule.status_change", target_id=str(rule.pk), metadata__status=RuleStatus.DRAFT.value
    ).exists()
    assert not AuditLog.objects.filter(action="rule.restore", target_id=str(rule.pk)).exists()


def test_sync_reports_skipped_archived_status_in_dry_run_and_command(rules_repo, engineer_user):
    metadata_path = write_rule(rules_repo)
    _commit(rules_repo)
    sync_rules(repo_path=rules_repo, pull=False)
    rule = Rule.objects.get(name="Suspicious Login")
    archive_rule(rule=rule, actor=engineer_user)

    dry_run = sync_rules(repo_path=rules_repo, pull=False, dry_run=True)
    assert dry_run.skipped_archived_statuses == [str(metadata_path)]
    assert Rule.objects.get(pk=rule.pk).status == RuleStatus.ARCHIVED

    stdout = StringIO()
    call_command("panoptes_sync_git", repo_path=str(rules_repo), no_pull=True, stdout=stdout)
    output = stdout.getvalue()
    assert "skipped archived status: 1" in output
    assert f"archived status kept: {metadata_path}" in output

    rule.refresh_from_db()
    assert rule.status == RuleStatus.ARCHIVED


def test_sync_archives_rule_and_reports_it_in_command(rules_repo):
    metadata_path = write_rule(rules_repo)
    _commit(rules_repo)
    call_command("panoptes_sync_git", repo_path=str(rules_repo), no_pull=True, stdout=StringIO())
    rule = Rule.objects.get(name="Suspicious Login")

    metadata_path.unlink()
    (metadata_path.parent / "query.cql").unlink()
    _commit(rules_repo, "delete rule")

    stdout = StringIO()
    call_command(
        "panoptes_sync_git",
        repo_path=str(rules_repo),
        no_pull=True,
        stdout=stdout,
    )

    output = stdout.getvalue()
    assert "archived: 1" in output
    assert f"archived rule: {rule.pk}" in output


def test_sync_does_not_archive_rule_never_committed_to_git(rules_repo):
    local_rule = create_rule(
        name="Local Only Rule",
        platform=Platform.CROWDSTRIKE,
        severity=Severity.LOW,
    )
    write_rule(rules_repo)
    _commit(rules_repo)

    result = sync_rules(repo_path=rules_repo, pull=False)

    local_rule.refresh_from_db()
    assert local_rule.status == RuleStatus.DRAFT
    assert result.archived == []


def test_sync_handles_rename_preserving_id_without_duplicate(rules_repo):
    rule_id = str(uuid.uuid4())
    old_path = write_rule(rules_repo, name="Old Name", extra={"id": rule_id})
    _commit(rules_repo)
    sync_rules(repo_path=rules_repo, pull=False)
    rule = Rule.objects.get(pk=rule_id)
    assert rule.name == "Old Name"

    old_path.unlink()
    (old_path.parent / "query.cql").unlink()
    new_path = write_rule(rules_repo, name="New Name", extra={"id": rule_id})
    _commit(rules_repo, "rename rule")

    result = sync_rules(repo_path=rules_repo, pull=False)

    assert Rule.objects.count() == 1
    rule.refresh_from_db()
    assert rule.name == "New Name"
    assert rule.status == RuleStatus.DRAFT
    assert result.archived == []
    assert result.updated == [str(new_path)]


def test_sync_dry_run_reports_without_writing(rules_repo):
    metadata_path = write_rule(rules_repo)
    _commit(rules_repo)

    preview = sync_rules(repo_path=rules_repo, pull=False, dry_run=True)
    assert preview.created == [str(metadata_path)]
    assert preview.updated == []
    assert preview.errors == []
    assert Rule.objects.count() == 0

    sync_rules(repo_path=rules_repo, pull=False)
    rule = Rule.objects.get(name="Suspicious Login")
    assert rule.versions.count() == 1

    write_rule(rules_repo, body="event_simpleName=UserLogonFailed AND x=1")
    _commit(rules_repo, "update query")
    preview = sync_rules(repo_path=rules_repo, pull=False, dry_run=True)
    assert preview.updated == [str(metadata_path)]
    rule.refresh_from_db()
    assert rule.versions.count() == 1
    assert rule.latest_version.body == "event_simpleName=UserLogonFailed"

    sync_rules(repo_path=rules_repo, pull=False)
    preview = sync_rules(repo_path=rules_repo, pull=False, dry_run=True)
    assert preview.skipped == [str(metadata_path)]

    metadata_path.unlink()
    (metadata_path.parent / "query.cql").unlink()
    _commit(rules_repo, "delete rule")
    preview = sync_rules(repo_path=rules_repo, pull=False, dry_run=True)
    assert preview.archived == [str(rule.pk)]
    rule.refresh_from_db()
    assert rule.status == RuleStatus.DRAFT


def test_sync_command_dry_run_reports_without_writing(rules_repo):
    write_rule(rules_repo)
    _commit(rules_repo)

    stdout = StringIO()
    call_command(
        "panoptes_sync_git",
        repo_path=str(rules_repo),
        no_pull=True,
        dry_run=True,
        stdout=stdout,
    )

    output = stdout.getvalue()
    assert "dry run: no changes written" in output
    assert "created: 1" in output
    assert Rule.objects.count() == 0


def _init_remote_with_rule(tmp_path, name="Suspicious Login"):
    bare = tmp_path / "remote.git"
    subprocess.run(["git", "init", "--bare", str(bare)], check=True, capture_output=True)
    seed = tmp_path / "seed"
    seed.mkdir()
    _git(seed, "init", "-b", "main")
    write_rule(seed, name=name)
    _commit(seed)
    _git(seed, "remote", "add", "origin", str(bare))
    _git(seed, "push", "-u", "origin", "main")
    return bare, seed


def test_sync_rejects_dirty_working_tree_on_pull(tmp_path):
    bare, _seed = _init_remote_with_rule(tmp_path)
    local = tmp_path / "local"
    sync_rules(repo_path=local, remote_url=str(bare), branch="main")
    (local / "dirty.txt").write_text("uncommitted", encoding="utf-8")

    with pytest.raises(RuleSyncError, match="uncommitted changes"):
        sync_rules(repo_path=local, remote_url=str(bare), branch="main")


def test_sync_reports_diverged_branch_clearly(tmp_path):
    bare, seed = _init_remote_with_rule(tmp_path)
    local = tmp_path / "local"
    sync_rules(repo_path=local, remote_url=str(bare), branch="main")

    # Remote gains a commit.
    write_rule(seed, body="event_simpleName=UserLogonFailed AND remote=1")
    _commit(seed, "remote change")
    _git(seed, "push", "origin", "main")

    # Local gains a different commit, so histories diverge.
    (local / "local.txt").write_text("local", encoding="utf-8")
    _commit(local, "local change")

    with pytest.raises(RuleSyncError, match="diverged"):
        sync_rules(repo_path=local, remote_url=str(bare), branch="main")


def test_sync_maps_commit_author_email_to_user(rules_repo, engineer_user):
    engineer_user.email = "Engineer@Example.com"
    engineer_user.save(update_fields=["email"])
    write_rule(rules_repo)
    _commit(rules_repo, email="engineer@example.com", name="Engineer")

    result = sync_rules(repo_path=rules_repo, pull=False)

    rule = Rule.objects.get(name="Suspicious Login")
    version = rule.latest_version
    assert version.author == engineer_user
    assert result.unmapped_authors == []


def test_sync_reports_unmapped_commit_author(rules_repo):
    write_rule(rules_repo)
    _commit(rules_repo, email="ghost@example.com", name="Ghost")

    result = sync_rules(repo_path=rules_repo, pull=False)

    rule = Rule.objects.get(name="Suspicious Login")
    assert rule.latest_version.author is None
    assert result.unmapped_authors == ["ghost@example.com"]


def test_sync_ignores_ambiguous_author_email(rules_repo):
    user_model = get_user_model()
    user_model.objects.create_user(
        username="one", password="pw-one-123", email="shared@example.com"
    )
    user_model.objects.create_user(
        username="two", password="pw-two-123", email="shared@example.com"
    )
    write_rule(rules_repo)
    _commit(rules_repo, email="shared@example.com")

    result = sync_rules(repo_path=rules_repo, pull=False)

    rule = Rule.objects.get(name="Suspicious Login")
    assert rule.latest_version.author is None
    assert result.unmapped_authors == ["shared@example.com"]


def test_sync_command_reports_unmapped_author(rules_repo):
    write_rule(rules_repo)
    _commit(rules_repo, email="ghost@example.com")

    stdout = StringIO()
    call_command(
        "panoptes_sync_git",
        repo_path=str(rules_repo),
        no_pull=True,
        stdout=stdout,
    )

    assert "unmapped author: ghost@example.com" in stdout.getvalue()


def test_sync_reconciles_orphaned_publish_commit(rules_repo):
    rule = create_rule(
        name="Orphaned Publish",
        platform=Platform.WIZ_DEFEND,
        severity=Severity.HIGH,
    )
    publish_rule_version(
        rule=rule,
        body="process.name = 'curl'",
        repo_path=rules_repo,
    )
    orphan_sha = commit_rule_snapshot(
        rule=rule,
        semver="0.1.1",
        body="process.name = 'wget'",
        change_summary="Orphaned publish",
        repo_path=rules_repo,
    )
    assert not RuleVersion.objects.filter(commit_sha=orphan_sha).exists()

    detected = orphaned_commits_for_rule(rule, repo_path=rules_repo)
    assert [(entry.sha, entry.version, entry.reason) for entry in detected] == [
        (orphan_sha, "0.1.1", "unindexed")
    ]

    result = sync_rules(repo_path=rules_repo, pull=False)

    rule.refresh_from_db()
    version = rule.latest_version
    assert version.semver == "0.1.1"
    assert version.body == "process.name = 'wget'"
    assert version.commit_sha == orphan_sha
    assert version.change_summary == "Orphaned publish"
    assert result.adopted_commits == [f"{rule.pk} v0.1.1 ({orphan_sha})"]
    assert result.orphaned_commits == []
    assert orphaned_commits_for_rule(rule, repo_path=rules_repo) == []
    audit = AuditLog.objects.get(action="rule.version_reconcile")
    assert audit.target_id == str(version.pk)
    assert audit.metadata["commit_sha"] == orphan_sha
    assert audit.metadata["version"] == "0.1.1"


def test_sync_reconcile_is_idempotent(rules_repo):
    rule = create_rule(
        name="Idempotent Reconcile",
        platform=Platform.WIZ_DEFEND,
        severity=Severity.HIGH,
    )
    publish_rule_version(rule=rule, body="process.name = 'curl'", repo_path=rules_repo)
    orphan_sha = commit_rule_snapshot(
        rule=rule,
        semver="0.1.1",
        body="process.name = 'wget'",
        repo_path=rules_repo,
    )

    first = sync_rules(repo_path=rules_repo, pull=False)
    second = sync_rules(repo_path=rules_repo, pull=False)

    assert first.adopted_commits == [f"{rule.pk} v0.1.1 ({orphan_sha})"]
    assert second.adopted_commits == []
    assert second.orphaned_commits == []
    assert rule.versions.count() == 2
    assert AuditLog.objects.filter(action="rule.version_reconcile").count() == 1


def test_sync_fresh_repo_does_not_report_orphan_for_created_rule(rules_repo):
    write_rule(rules_repo, version="0.1.0")
    _commit(rules_repo)

    result = sync_rules(repo_path=rules_repo, pull=False)

    assert result.created and not result.orphaned_commits
    rule = Rule.objects.get()
    assert rule.latest_version.semver == "0.1.0"
    assert orphaned_commits_for_rule(rule, repo_path=rules_repo) == []


def test_sync_dry_run_detects_orphaned_commit_without_adopting(rules_repo):
    rule = create_rule(
        name="Dry Run Orphan",
        platform=Platform.WIZ_DEFEND,
        severity=Severity.HIGH,
    )
    publish_rule_version(rule=rule, body="process.name = 'curl'", repo_path=rules_repo)
    orphan_sha = commit_rule_snapshot(
        rule=rule,
        semver="0.1.1",
        body="process.name = 'wget'",
        repo_path=rules_repo,
    )

    result = sync_rules(repo_path=rules_repo, pull=False, dry_run=True)

    assert result.adopted_commits == []
    assert result.orphaned_commits == [orphan_sha]
    rule.refresh_from_db()
    assert rule.versions.count() == 1
    assert not AuditLog.objects.filter(action="rule.version_reconcile").exists()


def test_reconcile_annotates_duplicate_commit_for_existing_version(rules_repo):
    rule = create_rule(
        name="Duplicate Commit",
        platform=Platform.WIZ_DEFEND,
        severity=Severity.HIGH,
    )
    first = publish_rule_version(
        rule=rule,
        body="process.name = 'curl'",
        repo_path=rules_repo,
    )
    duplicate_sha = commit_rule_snapshot(
        rule=rule,
        semver="0.1.0",
        body="process.name = 'duplicate'",
        change_summary="Retry wrote a second commit",
        repo_path=rules_repo,
    )
    assert duplicate_sha != first.commit_sha

    reconciled = reconcile_git_versions(repo_path=rules_repo)

    assert reconciled.adopted == []
    assert [(entry.sha, entry.reason) for entry in reconciled.orphaned] == [
        (duplicate_sha, "duplicate")
    ]
    assert rule.versions.count() == 1
    assert rule.latest_version.commit_sha == first.commit_sha
    assert not AuditLog.objects.filter(action="rule.version_reconcile").exists()
    detected = orphaned_commits_for_rule(rule, repo_path=rules_repo)
    assert [(entry.sha, entry.version, entry.reason) for entry in detected] == [
        (duplicate_sha, "0.1.0", "duplicate")
    ]


def test_reconcile_annotates_unindexed_commit_older_than_latest(rules_repo):
    rule = create_rule(
        name="Older Orphan",
        platform=Platform.WIZ_DEFEND,
        severity=Severity.HIGH,
    )
    publish_rule_version(
        rule=rule,
        body="process.name = 'curl'",
        repo_path=rules_repo,
    )
    publish_rule_version(
        rule=rule,
        body="process.name = 'wget'",
        bump="minor",
        repo_path=rules_repo,
    )
    older_sha = commit_rule_snapshot(
        rule=rule,
        semver="0.1.5",
        body="process.name = 'older'",
        change_summary="Historical orphan",
        repo_path=rules_repo,
    )

    reconciled = reconcile_git_versions(repo_path=rules_repo)

    assert reconciled.adopted == []
    assert [(entry.sha, entry.reason) for entry in reconciled.orphaned] == [
        (older_sha, "out_of_order")
    ]
    assert rule.versions.count() == 2
    assert not AuditLog.objects.filter(action="rule.version_reconcile").exists()


def test_sync_command_reports_remaining_orphaned_commit(rules_repo):
    rule = create_rule(
        name="Annotated Orphan",
        platform=Platform.WIZ_DEFEND,
        severity=Severity.HIGH,
    )
    publish_rule_version(rule=rule, body="process.name = 'curl'", repo_path=rules_repo)
    older_sha = commit_rule_snapshot(
        rule=rule,
        semver="0.0.9",
        body="process.name = 'older'",
        repo_path=rules_repo,
    )
    commit_rule_snapshot(
        rule=rule,
        semver="0.1.1",
        body="process.name = 'wget'",
        repo_path=rules_repo,
    )

    stdout = StringIO()
    call_command(
        "panoptes_sync_git",
        repo_path=str(rules_repo),
        no_pull=True,
        stdout=stdout,
    )
    output = stdout.getvalue()

    assert "reconciled commits: 1" in output
    assert "orphaned commits: 1" in output
    assert f"orphaned commit: {older_sha}" in output


def test_sync_command_reports_reconciled_and_orphaned_commits(rules_repo):
    rule = create_rule(
        name="Reported Orphan",
        platform=Platform.WIZ_DEFEND,
        severity=Severity.HIGH,
    )
    publish_rule_version(rule=rule, body="process.name = 'curl'", repo_path=rules_repo)
    orphan_sha = commit_rule_snapshot(
        rule=rule,
        semver="0.1.1",
        body="process.name = 'wget'",
        repo_path=rules_repo,
    )

    stdout = StringIO()
    call_command(
        "panoptes_sync_git",
        repo_path=str(rules_repo),
        no_pull=True,
        stdout=stdout,
    )
    output = stdout.getvalue()

    assert "reconciled commits: 1" in output
    assert f"reconciled commit: {rule.pk} v0.1.1 ({orphan_sha})" in output
    assert "orphaned commits: 0" in output
