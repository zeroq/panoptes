from __future__ import annotations

import re

from django.db import transaction

from panoptes.accounts.audit import record_audit
from panoptes.rules.models import (
    Rule,
    RuleException,
    RuleStatus,
    RuleVersion,
    Severity,
    VersionBump,
)

SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")


class VersionConflict(ValueError):
    pass


# Fields whose changes must be captured by a new RuleVersion + Git commit.
VERSIONED_METADATA_FIELDS = ("name", "description", "severity", "tags")


def parse_semver(value: str) -> tuple[int, int, int]:
    match = SEMVER_RE.fullmatch(str(value).strip())
    if match is None:
        raise ValueError(f"Invalid semantic version: {value!r}")
    return tuple(int(part) for part in match.groups())


def format_semver(major: int, minor: int, patch: int) -> str:
    return f"{major}.{minor}.{patch}"


@transaction.atomic
def create_rule(
    *,
    name: str,
    platform: str,
    severity: str = Severity.MEDIUM,
    status: str = RuleStatus.DRAFT,
    description: str = "",
    tags: list[str] | None = None,
    owner=None,
    created_by=None,
    body: str | None = None,
    metadata: dict | None = None,
    change_summary: str = "",
    rule_id=None,
) -> Rule:
    rule_kwargs = {
        "name": name,
        "description": description,
        "platform": platform,
        "severity": severity,
        "status": status,
        "tags": tags or [],
        "owner": owner,
        "created_by": created_by,
    }
    if rule_id is not None:
        rule_kwargs["id"] = rule_id
    rule = Rule.objects.create(**rule_kwargs)
    record_audit(
        created_by,
        "rule.create",
        target=rule,
        metadata={"platform": str(platform), "severity": str(severity)},
    )
    if body is not None:
        create_rule_version(
            rule=rule,
            body=body,
            author=created_by,
            metadata=metadata,
            change_summary=change_summary,
        )
    return rule


@transaction.atomic
def create_rule_version(
    *,
    rule: Rule,
    body: str,
    bump: str = VersionBump.PATCH,
    version: str | None = None,
    metadata: dict | None = None,
    author=None,
    commit_sha: str = "",
    change_summary: str = "",
    exceptions: list[dict] | None = None,
) -> RuleVersion:
    bump_choice = VersionBump(bump)
    if version is not None:
        major, minor, patch = parse_semver(version)
        latest = rule.latest_version
        if latest is not None and (major, minor, patch) <= (
            latest.major,
            latest.minor,
            latest.patch,
        ):
            raise VersionConflict(f"{version} must be greater than current version {latest.semver}")
    else:
        major, minor, patch = rule.next_semver(bump_choice)

    actor = author if getattr(author, "is_authenticated", False) else None
    rule_version = RuleVersion.objects.create(
        rule=rule,
        major=major,
        minor=minor,
        patch=patch,
        body=body,
        metadata=metadata or {},
        commit_sha=commit_sha,
        change_summary=change_summary,
        author=actor,
    )
    for exception in exceptions or []:
        payload = dict(exception)
        payload.setdefault("created_by", actor)
        RuleException.objects.create(rule_version=rule_version, **payload)
    record_audit(
        actor,
        "rule.version_create",
        target=rule_version,
        metadata={
            "rule_id": str(rule.pk),
            "version": rule_version.semver,
            "bump": "explicit" if version is not None else bump_choice.value,
        },
    )
    return rule_version


@transaction.atomic
def set_rule_status(*, rule: Rule, status: str, actor=None) -> Rule:
    status_choice = RuleStatus(status)
    rule.status = status_choice
    rule.save(update_fields=["status", "updated_at"])
    record_audit(
        actor,
        "rule.status_change",
        target=rule,
        metadata={"status": status_choice.value},
    )
    return rule
