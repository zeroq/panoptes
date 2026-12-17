from __future__ import annotations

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
    rule_version: RuleVersion,
    action: str,
    actor=None,
    enabled: bool = True,
    message: str = "",
    previous_deployment: Deployment | None = None,
    rollback_of: Deployment | None = None,
) -> Deployment:
    _validate_version(rule, rule_version)
    if target.platform != rule.platform:
        raise DeploymentConflict("Deployment target does not match the rule platform")

    state, _ = DeploymentState.objects.select_for_update().get_or_create(
        rule=rule,
        target=target,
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
    state.last_error = ""
    state.save(update_fields=["status", "desired_enabled", "last_error", "updated_at"])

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
            "version": rule_version.semver,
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
    )


@transaction.atomic
def mark_running(deployment: Deployment) -> Deployment:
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
            "version": locked.rule_version.semver,
            "target": locked.target.name,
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

    locked.status = DeploymentStatus.SYNCED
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

    state.current_version = locked.rule_version
    state.status = DeploymentStatus.SYNCED
    state.remote_id = remote_id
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
            "remote_id",
            "remote_state",
            "drift",
            "last_error",
            "desired_enabled",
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
            "version": locked.rule_version.semver,
            "target": locked.target.name,
            "remote_id": remote_id,
            "rollback_of": str(locked.rollback_of_id or ""),
        },
    )
    return locked


@transaction.atomic
def fail_deployment(deployment: Deployment, error: Exception) -> Deployment:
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
            "version": locked.rule_version.semver,
            "target": locked.target.name,
            "error": message,
            "retryable": bool(getattr(error, "retryable", False)),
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
    status = DeploymentStatus.DRIFTED if report.detected else DeploymentStatus.SYNCED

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
    if state.current_version is None:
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
            "version": locked.rule_version.semver,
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
