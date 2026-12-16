import pytest
from django.db import IntegrityError, transaction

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
