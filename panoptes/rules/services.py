from __future__ import annotations

import logging
import re
import time

from django.db import IntegrityError, OperationalError, transaction
from django.db.models import Count

from panoptes.accounts.audit import record_audit
from panoptes.accounts.models import AuditLog
from panoptes.rules.models import (
    Rule,
    RuleException,
    RuleStatus,
    RuleVersion,
    Severity,
    Tag,
    VersionBump,
)
from panoptes.rules.tags import normalize_tags

SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
SEMVER_CONSTRAINT = "unique_rule_semver"
VERSION_RETRY_ATTEMPTS = 5
VERSION_CONFLICT_MESSAGE = (
    "Another version of this rule was published concurrently. Reload the rule and try again."
)

logger = logging.getLogger(__name__)


class VersionConflict(ValueError):
    pass


class ArchivedRuleError(ValueError):
    pass


def lock_rule(rule: Rule) -> Rule:
    """Re-read a rule under a row lock so version allocation sees fresh state."""
    return Rule.objects.select_for_update().get(pk=rule.pk)


def is_semver_conflict(exc: IntegrityError) -> bool:
    message = str(exc)
    return SEMVER_CONSTRAINT in message or (
        "UNIQUE constraint failed" in message and "rules_ruleversion" in message
    )


def is_lock_conflict(exc: OperationalError) -> bool:
    """SQLite raises this instead of blocking when a writer holds the table."""
    message = str(exc).lower()
    return "database table is locked" in message or "database is locked" in message


def conflict_backoff(attempt: int) -> None:
    time.sleep(min(0.05 * attempt, 0.25))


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
        "tags": normalize_tags(tags or []),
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


def _allocate_semver(rule: Rule, bump: VersionBump, version: str | None) -> tuple[int, int, int]:
    if version is None:
        return rule.next_semver(bump)
    major, minor, patch = parse_semver(version)
    latest = rule.latest_version
    if latest is not None and (major, minor, patch) <= (
        latest.major,
        latest.minor,
        latest.patch,
    ):
        raise VersionConflict(f"{version} must be greater than current version {latest.semver}")
    return (major, minor, patch)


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
    """Create an immutable version, allocating the semver under a row lock.

    Concurrent publishers are serialized on the ``Rule`` row. On backends
    without row locking (SQLite) a lost update surfaces as an ``IntegrityError``
    on the semver constraint; automatic bumps are retried against fresh state.
    """
    bump_choice = VersionBump(bump)
    last_error: Exception | None = None
    for attempt in range(1, VERSION_RETRY_ATTEMPTS + 1):
        try:
            with transaction.atomic():
                locked = lock_rule(rule)
                major, minor, patch = _allocate_semver(locked, bump_choice, version)

                actor = author if getattr(author, "is_authenticated", False) else None
                rule_version = RuleVersion.objects.create(
                    rule=locked,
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
                        "rule_id": str(locked.pk),
                        "version": rule_version.semver,
                        "bump": "explicit" if version is not None else bump_choice.value,
                    },
                )
                return rule_version
        except IntegrityError as exc:
            if version is not None or not is_semver_conflict(exc):
                raise
            last_error = exc
            logger.info(
                "Retrying rule version allocation after semver conflict",
                extra={"rule_id": str(rule.pk), "attempt": attempt},
            )
        except OperationalError as exc:
            if version is not None or not is_lock_conflict(exc):
                raise
            last_error = exc
            logger.info(
                "Retrying rule version allocation after database lock",
                extra={"rule_id": str(rule.pk), "attempt": attempt},
            )
            conflict_backoff(attempt)
    raise VersionConflict(VERSION_CONFLICT_MESSAGE) from last_error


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


def _last_archived_status(rule: Rule) -> str:
    entry = (
        AuditLog.objects.filter(
            action="rule.archive",
            target_type=rule._meta.label_lower,
            target_id=str(rule.pk),
        )
        .order_by("-created_at")
        .first()
    )
    candidate = (entry.metadata or {}).get("previous_status") if entry else None
    valid = {choice.value for choice in RuleStatus if choice != RuleStatus.ARCHIVED}
    if candidate in valid:
        return candidate
    return RuleStatus.DRAFT.value


@transaction.atomic
def archive_rule(*, rule: Rule, actor=None, reason: str = "") -> Rule:
    """Soft-delete a rule; history and versions stay intact."""
    if rule.status == RuleStatus.ARCHIVED:
        return rule
    previous_status = str(rule.status)
    rule.status = RuleStatus.ARCHIVED
    rule.save(update_fields=["status", "updated_at"])
    metadata = {"previous_status": previous_status}
    if reason:
        metadata["reason"] = reason
    record_audit(
        actor,
        "rule.archive",
        target=rule,
        metadata=metadata,
    )
    return rule


@transaction.atomic
def sync_rule_tags(rule: Rule) -> Rule:
    """Normalize tags and resync the catalog tag index for a rule.

    Call after migrations or maintenance scripts that bypass the normal
    ``Rule.save()``/``RuleQuerySet`` write paths.
    """
    rule.tags = normalize_tags(rule.tags or [])
    rule.save(update_fields=["tags", "updated_at"])
    return rule


@transaction.atomic
def restore_rule(*, rule: Rule, actor=None, status: str | None = None) -> Rule:
    """Restore an archived rule to its pre-archive status (or an explicit one)."""
    if rule.status != RuleStatus.ARCHIVED:
        return rule
    target = RuleStatus(status) if status is not None else RuleStatus(_last_archived_status(rule))
    if target == RuleStatus.ARCHIVED:
        raise ValueError("Cannot restore a rule to the archived status")
    rule.status = target
    rule.save(update_fields=["status", "updated_at"])
    record_audit(
        actor,
        "rule.restore",
        target=rule,
        metadata={
            "status": target.value,
            "previous_status": RuleStatus.ARCHIVED.value,
        },
    )
    return rule


@transaction.atomic
def prune_unused_tags(*, actor=None, dry_run: bool = False) -> list[str]:
    """Delete `Tag` rows with no linked rules; audit the removed names."""
    unused = list(
        Tag.objects.select_for_update()
        .annotate(rule_total=Count("rules", distinct=True))
        .filter(rule_total=0)
        .order_by("name")
    )
    names = [tag.name for tag in unused]
    if dry_run or not unused:
        return names
    Tag.objects.filter(pk__in=[tag.pk for tag in unused]).delete()
    record_audit(
        actor,
        "tag.prune",
        target_type="rules.tag",
        target_id="",
        metadata={"tags": names, "count": len(names)},
    )
    return names


@transaction.atomic
def merge_tags(*, source: Tag, target: Tag, actor=None) -> int:
    """Relink rules from `source` to `target`, then delete the source tag."""
    if source.pk == target.pk:
        raise ValueError("Cannot merge a tag into itself")
    source = Tag.objects.select_for_update().get(pk=source.pk)
    target = Tag.objects.select_for_update().get(pk=target.pk)
    source_name = source.name
    target_name = target.name
    merged = 0
    for rule in Rule.objects.prefetch_related("tag_links").all():
        tags = list(rule.tags or [])
        has_source = source_name in tags
        is_linked = any(tag.pk == source.pk for tag in rule.tag_links.all())
        if not has_source and not is_linked:
            continue
        if has_source:
            rule.tags = [target_name if tag == source_name else tag for tag in tags]
        else:
            rule.tags = tags
        rule.save(update_fields=["tags", "updated_at"])
        merged += 1
    source_pk = source.pk
    source.delete()
    record_audit(
        actor,
        "tag.merge",
        target_type="rules.tag",
        target_id=str(source_pk),
        metadata={
            "source": source_name,
            "target": target_name,
            "merged_rule_count": merged,
        },
    )
    return merged
