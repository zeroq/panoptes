from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import asdict
from datetime import datetime

from django.db import IntegrityError, transaction
from django.utils import timezone

from panoptes.accounts.audit import record_audit
from panoptes.connectors.base import DeploymentResult, RemoteRuleState
from panoptes.deployments.drift import DriftReport
from panoptes.deployments.errors import DeploymentConflict
from panoptes.deployments.models import (
    Deployment,
    DeploymentAction,
    DeploymentState,
    DeploymentStatus,
    DeploymentTarget,
)
from panoptes.rules.models import Rule, RuleStatus, RuleVersion


def normalize_scope_exclusions(values: str | Iterable[str] | None) -> list[str]:
    """Normalize managed-rule scope exclusions to a deduplicated list."""
    if values is None:
        return []
    if isinstance(values, str):
        items: Iterable[object] = re.split(r"[,\n]", values)
    else:
        items = values
    normalized: list[str] = []
    for value in items:
        text = str(value or "").strip()
        if text and text not in normalized:
            normalized.append(text)
    return normalized


def remote_state_to_dict(remote_state: RemoteRuleState) -> dict:
    return asdict(remote_state)


def get_state(rule: Rule, target: DeploymentTarget) -> DeploymentState:
    state, _ = DeploymentState.objects.get_or_create(rule=rule, target=target)
    return state


def _validate_version(rule: Rule, rule_version: RuleVersion) -> None:
    if rule_version.rule_id != rule.pk:
        raise DeploymentConflict("Rule version does not belong to this rule")


def _current_deployment(rule: Rule, target: DeploymentTarget) -> Deployment | None:
    return (
        Deployment.objects.filter(
            rule=rule,
            target=target,
            status=DeploymentStatus.SYNCED,
        )
        .order_by("-created_at")
        .first()
    )


ACTIVE_DEPLOYMENT_STATUSES = (
    DeploymentStatus.PENDING,
    DeploymentStatus.RUNNING,
)


def _active_deployment(rule: Rule, target: DeploymentTarget) -> Deployment | None:
    return (
        Deployment.objects.filter(
            rule=rule,
            target=target,
            status__in=ACTIVE_DEPLOYMENT_STATUSES,
        )
        .order_by("-created_at")
        .first()
    )


@transaction.atomic
def _request_deployment(
    *,
    rule: Rule,
    target: DeploymentTarget,
    rule_version: RuleVersion | None,
    action: str,
    actor=None,
    enabled: bool = True,
    message: str = "",
    previous_deployment: Deployment | None = None,
    rollback_of: Deployment | None = None,
    remote_kind: str | None = None,
    remote_id: str | None = None,
    generate_issue: bool | None = None,
    scope_exclusions: str | Iterable[str] | None = None,
    sync_desired: bool = True,
) -> Deployment:
    if rule_version is not None:
        _validate_version(rule, rule_version)
    if target.platform != rule.platform:
        raise DeploymentConflict("Deployment target does not match the rule platform")

    kind = remote_kind or ("managed" if rule_version is None else "custom")
    if kind == "managed" and not str(remote_id or "").strip():
        raise DeploymentConflict("A remote managed rule id is required")
    normalized_scope = (
        normalize_scope_exclusions(scope_exclusions) if scope_exclusions is not None else None
    )
    normalized_remote_id = str(remote_id or "").strip()

    state, _ = DeploymentState.objects.select_for_update().get_or_create(
        rule=rule,
        target=target,
    )
    if sync_desired:
        if kind == "managed" and state.remote_kind and state.remote_kind != "managed":
            raise DeploymentConflict(
                "This target is already tracking a custom deployment; "
                "cannot attach a managed override to it"
            )
        if (
            kind == "custom"
            and state.remote_kind == "managed"
            and (state.remote_id or state.desired_scope_exclusions)
        ):
            raise DeploymentConflict(
                "This target is linked to a managed remote rule; "
                "update the managed override instead of deploying a custom version"
            )
    active = _active_deployment(rule, target)
    if active is not None:
        raise DeploymentConflict(
            f"A {active.get_action_display().lower()} is already "
            f"{active.get_status_display().lower()} for this rule and target; "
            "wait for it to finish before requesting another action"
        )
    if previous_deployment is None:
        previous_deployment = (
            Deployment.objects.filter(rule=rule, target=target).order_by("-created_at").first()
        )

    try:
        with transaction.atomic():
            deployment = Deployment.objects.create(
                rule=rule,
                rule_version=rule_version,
                target=target,
                action=action,
                status=DeploymentStatus.PENDING,
                enabled=enabled,
                remote_kind=kind,
                generate_issue=generate_issue,
                scope_exclusions=normalized_scope,
                remote_id=normalized_remote_id if kind == "managed" else "",
                message=message,
                requested_by=actor if getattr(actor, "is_authenticated", False) else None,
                previous_deployment=previous_deployment,
                rollback_of=rollback_of,
            )
    except IntegrityError as exc:
        raise DeploymentConflict(
            "Another deployment request for this rule and target is already pending or running"
        ) from exc

    state.status = DeploymentStatus.PENDING
    state.desired_enabled = enabled
    if sync_desired:
        state.remote_kind = kind
        if kind == "managed":
            state.current_version = None
            state.remote_id = normalized_remote_id
            if generate_issue is not None:
                state.desired_generate_issue = generate_issue
            if normalized_scope is not None:
                state.desired_scope_exclusions = normalized_scope
    state.last_error = ""
    state.save(
        update_fields=[
            "status",
            "desired_enabled",
            "remote_kind",
            "current_version",
            "remote_id",
            "desired_generate_issue",
            "desired_scope_exclusions",
            "last_error",
            "updated_at",
        ]
    )

    record_audit(
        actor,
        "deployment.request",
        target=deployment,
        metadata={
            "action": action,
            "rule_id": str(rule.pk),
            "target_id": str(target.pk),
            "target": target.name,
            "environment": target.environment,
            "version": rule_version.semver if rule_version is not None else "",
            "remote_kind": kind,
            "remote_id": normalized_remote_id,
            "enabled": enabled,
            "generate_issue": generate_issue,
            "scope_exclusions": normalized_scope or [],
            "rollback_of": str(rollback_of.pk) if rollback_of else "",
        },
    )
    return deployment


def _ensure_not_archived(rule: Rule) -> None:
    if rule.status == RuleStatus.ARCHIVED:
        raise DeploymentConflict(
            "Cannot perform this action on an archived rule; "
            "restore it to a non-archived status first"
        )


def request_deploy(
    *,
    rule: Rule,
    target: DeploymentTarget,
    rule_version: RuleVersion,
    actor=None,
    enabled: bool = True,
    message: str = "",
) -> Deployment:
    _ensure_not_archived(rule)
    return _request_deployment(
        rule=rule,
        target=target,
        rule_version=rule_version,
        action=DeploymentAction.DEPLOY,
        actor=actor,
        enabled=enabled,
        message=message,
    )


def request_managed_override(
    *,
    rule: Rule,
    target: DeploymentTarget,
    remote_id: str,
    enabled: bool = True,
    generate_issue: bool | None = None,
    scope_exclusions: str | Iterable[str] | None = None,
    actor=None,
    message: str = "",
) -> Deployment:
    """Queue a managed-rule override update without requiring a local version body."""
    _ensure_not_archived(rule)
    return _request_deployment(
        rule=rule,
        target=target,
        rule_version=None,
        action=DeploymentAction.DEPLOY,
        actor=actor,
        enabled=enabled,
        message=message,
        remote_kind="managed",
        remote_id=remote_id,
        generate_issue=generate_issue,
        scope_exclusions=scope_exclusions,
    )


def _synced_managed_history(rule: Rule, target: DeploymentTarget, limit: int = 2):
    return list(
        Deployment.objects.filter(
            rule=rule,
            target=target,
            remote_kind="managed",
            status__in=[DeploymentStatus.SYNCED, DeploymentStatus.DISABLED],
        )
        .exclude(action=DeploymentAction.DRIFT_CHECK)
        .order_by("-created_at")[:limit]
    )


@transaction.atomic
def request_disable(
    *,
    rule: Rule,
    target: DeploymentTarget,
    actor=None,
    message: str = "",
) -> Deployment:
    """Queue disabling a deployed rule on a target.

    Unlike deploy/rollback this is allowed for archived rules so operators can
    stop detections while archiving. The outcome is recorded as its own
    ``Deployment`` history row for the target.
    """
    if target.platform != rule.platform:
        raise DeploymentConflict("Deployment target does not match the rule platform")
    state = DeploymentState.objects.select_for_update().filter(rule=rule, target=target).first()
    if state is None or not state.remote_id:
        raise DeploymentConflict("This rule has no remote deployment to disable on this target")
    active = _active_deployment(rule, target)
    if active is not None:
        raise DeploymentConflict(
            f"A {active.get_action_display().lower()} is already "
            f"{active.get_status_display().lower()} for this rule and target; "
            "wait for it to finish before requesting another action"
        )
    previous = Deployment.objects.filter(rule=rule, target=target).order_by("-created_at").first()
    try:
        with transaction.atomic():
            deployment = Deployment.objects.create(
                rule=rule,
                rule_version=state.current_version,
                target=target,
                action=DeploymentAction.DISABLE,
                status=DeploymentStatus.PENDING,
                enabled=False,
                remote_kind=state.remote_kind or "custom",
                remote_id=state.remote_id,
                message=message,
                requested_by=actor if getattr(actor, "is_authenticated", False) else None,
                previous_deployment=previous,
            )
    except IntegrityError as exc:
        raise DeploymentConflict(
            "Another deployment request for this rule and target is already pending or running"
        ) from exc
    state.status = DeploymentStatus.PENDING
    state.desired_enabled = False
    state.last_error = ""
    state.save(update_fields=["status", "desired_enabled", "last_error", "updated_at"])
    record_audit(
        actor,
        "deployment.request",
        target=deployment,
        metadata={
            "action": DeploymentAction.DISABLE,
            "rule_id": str(rule.pk),
            "target_id": str(target.pk),
            "target": target.name,
            "environment": target.environment,
            "version": state.current_version.semver if state.current_version_id else "",
            "remote_kind": deployment.remote_kind,
            "remote_id": deployment.remote_id,
            "enabled": False,
            "generate_issue": None,
            "scope_exclusions": [],
            "rollback_of": "",
        },
    )
    return deployment


def request_managed_rollback(
    *,
    rule: Rule,
    target: DeploymentTarget,
    actor=None,
    message: str = "",
) -> Deployment:
    """Restore the desired override values from the previous managed deployment."""
    _ensure_not_archived(rule)
    history = _synced_managed_history(rule, target, limit=2)
    if len(history) < 2:
        raise DeploymentConflict("No previous managed override is available to roll back to")
    current, previous = history
    state = DeploymentState.objects.filter(rule=rule, target=target).first()
    remote_id = previous.remote_id or current.remote_id or (state.remote_id if state else "")
    previous_scope = (
        previous.scope_exclusions
        if previous.scope_exclusions is not None
        else (list(state.desired_scope_exclusions) if state else [])
    )
    previous_generate_issue = (
        previous.generate_issue
        if previous.generate_issue is not None
        else (state.desired_generate_issue if state else None)
    )
    return _request_deployment(
        rule=rule,
        target=target,
        rule_version=None,
        action=DeploymentAction.ROLLBACK,
        actor=actor,
        enabled=previous.enabled,
        message=message or "Roll back to the previous managed override",
        remote_kind="managed",
        remote_id=remote_id,
        generate_issue=previous_generate_issue,
        scope_exclusions=previous_scope,
        previous_deployment=current,
        rollback_of=current,
    )


def request_rollback(
    *,
    rule: Rule,
    target: DeploymentTarget,
    rule_version: RuleVersion,
    actor=None,
    message: str = "",
) -> Deployment:
    _ensure_not_archived(rule)
    current = _current_deployment(rule, target)
    return _request_deployment(
        rule=rule,
        target=target,
        rule_version=rule_version,
        action=DeploymentAction.ROLLBACK,
        actor=actor,
        enabled=True,
        message=message,
        previous_deployment=current,
        rollback_of=current,
    )


def request_drift_check(
    *,
    rule: Rule,
    target: DeploymentTarget,
    actor=None,
) -> Deployment:
    state = DeploymentState.objects.filter(rule=rule, target=target).first()
    if state is None or not state.remote_id:
        raise DeploymentConflict("This rule has not been deployed to the selected target")
    is_managed = state.remote_kind == "managed"
    rule_version = None
    if not is_managed:
        rule_version = state.current_version or rule.latest_version
        if rule_version is None:
            raise DeploymentConflict("This rule has no version to compare")
    return _request_deployment(
        rule=rule,
        target=target,
        rule_version=rule_version,
        action=DeploymentAction.DRIFT_CHECK,
        actor=actor,
        enabled=state.desired_enabled,
        message="Drift check",
        remote_kind=state.remote_kind or "custom",
        remote_id=state.remote_id if is_managed else None,
        generate_issue=state.desired_generate_issue if is_managed else None,
        scope_exclusions=(list(state.desired_scope_exclusions) if is_managed else None),
        sync_desired=False,
    )


@transaction.atomic
def mark_running(deployment: Deployment, *, attempt: int = 1) -> Deployment:
    locked = Deployment.objects.select_for_update().get(pk=deployment.pk)
    if locked.is_terminal:
        return locked
    now = timezone.now()
    locked.status = DeploymentStatus.RUNNING
    locked.started_at = now
    locked.save(update_fields=["status", "started_at"])

    state, _ = DeploymentState.objects.select_for_update().get_or_create(
        rule=locked.rule,
        target=locked.target,
    )
    state.status = DeploymentStatus.RUNNING
    state.last_error = ""
    state.save(update_fields=["status", "last_error", "updated_at"])

    record_audit(
        locked.requested_by,
        "deployment.started",
        target=locked,
        metadata={
            "action": locked.action,
            "version": locked.rule_version.semver if locked.rule_version_id else "",
            "remote_kind": locked.remote_kind or "custom",
            "target": locked.target.name,
            "attempt": attempt,
        },
    )
    return locked


@transaction.atomic
def complete_deployment(
    deployment: Deployment,
    result: DeploymentResult,
    *,
    remote_state: RemoteRuleState | None = None,
) -> Deployment:
    locked = (
        Deployment.objects.select_for_update()
        .select_related("rule", "target", "rule_version", "requested_by")
        .get(pk=deployment.pk)
    )
    now = timezone.now()
    state, _ = DeploymentState.objects.select_for_update().get_or_create(
        rule=locked.rule,
        target=locked.target,
    )
    remote_id = result.remote_id or state.remote_id
    state_payload = remote_state_to_dict(remote_state) if remote_state else dict(result.raw)

    is_managed = locked.remote_kind == "managed" or locked.rule_version_id is None
    status = DeploymentStatus.DISABLED if not locked.enabled else DeploymentStatus.SYNCED
    locked.status = status
    locked.remote_id = remote_id
    locked.remote_state = state_payload
    locked.message = result.message
    locked.finished_at = now
    locked.save(
        update_fields=[
            "status",
            "remote_id",
            "remote_state",
            "message",
            "finished_at",
        ]
    )

    if is_managed:
        state.current_version = None
        state.remote_kind = "managed"
        if locked.remote_id:
            state.remote_id = locked.remote_id
        if locked.generate_issue is not None:
            state.desired_generate_issue = locked.generate_issue
        if locked.scope_exclusions is not None:
            state.desired_scope_exclusions = normalize_scope_exclusions(locked.scope_exclusions)
    else:
        state.current_version = locked.rule_version
        state.remote_kind = locked.remote_kind or "custom"
        state.remote_id = remote_id
    state.status = status
    state.remote_state = state_payload
    state.drift = {}
    state.last_error = ""
    state.desired_enabled = locked.enabled
    state.last_deployed_at = now
    state.last_deployed_by = locked.requested_by
    state.save(
        update_fields=[
            "current_version",
            "status",
            "remote_kind",
            "remote_id",
            "remote_state",
            "drift",
            "last_error",
            "desired_enabled",
            "desired_generate_issue",
            "desired_scope_exclusions",
            "last_deployed_at",
            "last_deployed_by",
            "updated_at",
        ]
    )

    record_audit(
        locked.requested_by,
        "deployment.succeeded",
        target=locked,
        metadata={
            "action": locked.action,
            "version": locked.rule_version.semver if locked.rule_version_id else "",
            "remote_kind": "managed" if is_managed else (locked.remote_kind or "custom"),
            "enabled": locked.enabled,
            "generate_issue": locked.generate_issue,
            "scope_exclusions": (
                normalize_scope_exclusions(locked.scope_exclusions)
                if locked.scope_exclusions is not None
                else []
            ),
            "target": locked.target.name,
            "remote_id": remote_id,
            "rollback_of": str(locked.rollback_of_id or ""),
            "description_truncated": result.description_truncated,
            "original_description_length": result.original_description_length,
            "dropped_tags": list(result.dropped_tags),
            "dropped_tag_count": result.dropped_tag_count,
        },
    )
    return locked


@transaction.atomic
def schedule_deployment_retry(
    deployment: Deployment,
    error: Exception,
    *,
    attempt: int,
    max_attempts: int,
    delay_seconds: float,
    retry_after: float | None = None,
) -> Deployment:
    """Return a failed attempt to a queued state while Celery retries it."""
    locked = (
        Deployment.objects.select_for_update()
        .select_related("rule", "target", "rule_version", "requested_by")
        .get(pk=deployment.pk)
    )
    error_message = str(error) or error.__class__.__name__
    locked.status = DeploymentStatus.PENDING
    locked.message = f"Retry {attempt + 1}/{max_attempts} in {delay_seconds:g}s: {error_message}"
    locked.save(update_fields=["status", "message"])

    state, _ = DeploymentState.objects.select_for_update().get_or_create(
        rule=locked.rule,
        target=locked.target,
    )
    state.status = DeploymentStatus.PENDING
    state.last_error = error_message
    state.save(update_fields=["status", "last_error", "updated_at"])

    record_audit(
        locked.requested_by,
        "deployment.retry",
        target=locked,
        metadata={
            "action": locked.action,
            "version": locked.rule_version.semver if locked.rule_version_id else "",
            "remote_kind": locked.remote_kind or "custom",
            "target": locked.target.name,
            "attempt": attempt,
            "max_attempts": max_attempts,
            "delay_seconds": delay_seconds,
            "retry_after": retry_after,
            "error": error_message,
            "error_type": error.__class__.__name__,
            "retryable": True,
        },
    )
    return locked


@transaction.atomic
def fail_deployment(
    deployment: Deployment,
    error: Exception,
    *,
    attempts: int = 1,
    max_attempts: int | None = None,
) -> Deployment:
    locked = (
        Deployment.objects.select_for_update()
        .select_related("rule", "target", "rule_version", "requested_by")
        .get(pk=deployment.pk)
    )
    now = timezone.now()
    message = str(error) or error.__class__.__name__
    locked.status = DeploymentStatus.FAILED
    locked.message = message
    locked.finished_at = now
    locked.save(update_fields=["status", "message", "finished_at"])

    state, _ = DeploymentState.objects.select_for_update().get_or_create(
        rule=locked.rule,
        target=locked.target,
    )
    state.status = DeploymentStatus.FAILED
    state.last_error = message
    state.save(update_fields=["status", "last_error", "updated_at"])

    record_audit(
        locked.requested_by,
        "deployment.failed",
        target=locked,
        metadata={
            "action": locked.action,
            "version": locked.rule_version.semver if locked.rule_version_id else "",
            "remote_kind": locked.remote_kind or "custom",
            "target": locked.target.name,
            "error": message,
            "retryable": bool(getattr(error, "retryable", False)),
            "attempts": attempts,
            "max_attempts": max_attempts or attempts,
        },
    )
    return locked


@transaction.atomic
def complete_drift_check(
    deployment: Deployment,
    report: DriftReport,
    remote_state: RemoteRuleState,
    *,
    checked_at: datetime | None = None,
) -> Deployment:
    locked = (
        Deployment.objects.select_for_update()
        .select_related("rule", "target", "rule_version", "requested_by")
        .get(pk=deployment.pk)
    )
    now = checked_at or timezone.now()
    payload = remote_state_to_dict(remote_state)
    drift_payload = report.as_dict(checked_at=now.isoformat())
    is_managed = locked.remote_kind == "managed" or locked.rule_version_id is None
    if report.detected:
        status = DeploymentStatus.DRIFTED
    elif is_managed and not locked.enabled:
        status = DeploymentStatus.DISABLED
    else:
        status = DeploymentStatus.SYNCED

    locked.status = status
    locked.remote_id = remote_state.remote_id
    locked.remote_state = payload
    locked.drift = drift_payload
    locked.message = (
        f"Detected {len(report.differences)} drift difference(s)"
        if report.detected
        else "Remote state matches the deployed version"
    )
    locked.finished_at = now
    locked.save(
        update_fields=[
            "status",
            "remote_id",
            "remote_state",
            "drift",
            "message",
            "finished_at",
        ]
    )

    state, _ = DeploymentState.objects.select_for_update().get_or_create(
        rule=locked.rule,
        target=locked.target,
    )
    if is_managed:
        state.current_version = None
        state.remote_kind = "managed"
    elif state.current_version is None:
        state.current_version = locked.rule_version
    state.status = status
    state.remote_id = remote_state.remote_id
    state.remote_state = payload
    state.drift = drift_payload if report.detected else {}
    state.last_checked_at = now
    state.last_error = ""
    state.save(
        update_fields=[
            "current_version",
            "remote_kind",
            "status",
            "remote_id",
            "remote_state",
            "drift",
            "last_checked_at",
            "last_error",
            "updated_at",
        ]
    )

    record_audit(
        locked.requested_by,
        "deployment.drift_check",
        target=locked,
        metadata={
            "detected": report.detected,
            "difference_count": len(report.differences),
            "version": locked.rule_version.semver if locked.rule_version_id else "",
            "remote_kind": locked.remote_kind or ("managed" if is_managed else "custom"),
            "target": locked.target.name,
        },
    )
    return locked


def queue_all_drift_checks() -> list[Deployment]:
    deployments = []
    states = (
        DeploymentState.objects.select_related("rule", "target")
        .exclude(remote_id="")
        .order_by("rule_id", "target_id")
    )
    for state in states:
        try:
            deployments.append(request_drift_check(rule=state.rule, target=state.target))
        except DeploymentConflict:
            continue
    return deployments
