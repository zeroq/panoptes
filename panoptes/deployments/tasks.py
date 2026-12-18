from __future__ import annotations

import logging

from celery import shared_task
from django.conf import settings

from panoptes.connectors import ConnectorError
from panoptes.deployments.connectors import connector_for_target
from panoptes.deployments.contracts import verify_connector_contract
from panoptes.deployments.drift import compare_managed_override, compare_remote_state
from panoptes.deployments.errors import DeploymentConflict
from panoptes.deployments.models import Deployment, DeploymentAction
from panoptes.deployments.progress import broadcast_deployment
from panoptes.deployments.retry import classify_failure
from panoptes.deployments.services import (
    complete_deployment,
    complete_drift_check,
    fail_deployment,
    get_state,
    mark_running,
    queue_all_drift_checks,
    schedule_deployment_retry,
)

logger = logging.getLogger(__name__)


def _attempt_number(task) -> int:
    return int(getattr(task.request, "retries", 0) or 0) + 1


@shared_task(bind=True, max_retries=None)
def deploy_rule_deployment(self, deployment_id) -> dict:
    deployment = (
        Deployment.objects.select_related("rule", "rule_version", "target", "requested_by")
        .filter(pk=deployment_id)
        .first()
    )
    if deployment is None:
        return {"status": "missing", "deployment_id": str(deployment_id)}
    if deployment.action not in {
        DeploymentAction.DEPLOY,
        DeploymentAction.ROLLBACK,
        DeploymentAction.DISABLE,
    }:
        return {"status": "skipped", "deployment_id": str(deployment.pk)}
    if deployment.is_terminal:
        return {"status": deployment.status, "deployment_id": str(deployment.pk)}

    attempt = _attempt_number(self)
    deployment = mark_running(deployment, attempt=attempt)
    broadcast_deployment(deployment, "started", message="Deployment started")
    state = get_state(deployment.rule, deployment.target)
    connector = None
    try:
        connector = connector_for_target(deployment.target)
        is_managed = deployment.remote_kind == "managed" or deployment.rule_version_id is None
        if deployment.action == DeploymentAction.DISABLE:
            remote_id = deployment.remote_id or state.remote_id
            if not remote_id:
                raise DeploymentConflict("This rule has no remote id to disable")
            result = connector.set_rule_status(remote_id, enabled=False)
        elif is_managed:
            remote_id = deployment.remote_id or state.remote_id
            if not remote_id:
                raise DeploymentConflict("This managed rule has no remote id configured")
            result = connector.update_managed_override(
                remote_id,
                enabled=deployment.enabled,
                generate_issue=deployment.generate_issue,
                scope_exclusions=deployment.scope_exclusions,
            )
        else:
            result = connector.deploy_rule(
                deployment.rule_version,
                remote_id=state.remote_id or None,
                enabled=deployment.enabled,
                target=deployment.target.environment,
            )
        remote_state = None
        if result.remote_id:
            try:
                remote_state = connector.fetch_deployed_state(result.remote_id)
            except Exception:  # noqa: BLE001
                logger.warning(
                    "Deployment succeeded but remote state refresh failed",
                    exc_info=True,
                    extra={"deployment_id": str(deployment.pk)},
                )
        deployment = complete_deployment(deployment, result, remote_state=remote_state)
    except Exception as exc:
        decision = classify_failure(exc, attempt=attempt)
        if decision.should_retry:
            deployment = schedule_deployment_retry(
                deployment,
                exc,
                attempt=decision.attempt,
                max_attempts=decision.max_attempts,
                delay_seconds=decision.delay_seconds,
                retry_after=decision.retry_after,
            )
            broadcast_deployment(deployment, "retrying", message=deployment.message)
            raise self.retry(exc=exc, countdown=decision.delay_seconds) from exc
        deployment = fail_deployment(
            deployment,
            exc,
            attempts=decision.attempt,
            max_attempts=decision.max_attempts,
        )
        broadcast_deployment(deployment, "failed", message=str(exc))
        raise
    finally:
        if connector is not None:
            connector.close()

    broadcast_deployment(deployment, "succeeded", message=deployment.message)
    return {"status": deployment.status, "deployment_id": str(deployment.pk)}


@shared_task(bind=True, max_retries=None)
def check_deployment_drift(self, deployment_id) -> dict:
    deployment = (
        Deployment.objects.select_related("rule", "rule_version", "target", "requested_by")
        .filter(pk=deployment_id)
        .first()
    )
    if deployment is None:
        return {"status": "missing", "deployment_id": str(deployment_id)}
    if deployment.action != DeploymentAction.DRIFT_CHECK:
        return {"status": "skipped", "deployment_id": str(deployment.pk)}
    if deployment.is_terminal:
        return {"status": deployment.status, "deployment_id": str(deployment.pk)}

    attempt = _attempt_number(self)
    deployment = mark_running(deployment, attempt=attempt)
    broadcast_deployment(deployment, "started", message="Drift check started")
    state = get_state(deployment.rule, deployment.target)
    connector = None
    try:
        if not state.remote_id:
            raise DeploymentConflict("This rule has not been deployed to the selected target")
        connector = connector_for_target(deployment.target)
        remote_state = connector.fetch_deployed_state(state.remote_id)
        is_managed = (
            deployment.remote_kind == "managed"
            or state.remote_kind == "managed"
            or deployment.rule_version_id is None
        )
        if is_managed:
            report = compare_managed_override(
                remote_state,
                enabled=state.desired_enabled,
                generate_issue=state.desired_generate_issue,
                scope_exclusions=list(state.desired_scope_exclusions or []),
            )
        else:
            report = compare_remote_state(
                deployment.rule_version,
                remote_state,
                expected_enabled=state.desired_enabled,
            )
        deployment = complete_drift_check(deployment, report, remote_state)
    except Exception as exc:
        decision = classify_failure(exc, attempt=attempt)
        if decision.should_retry:
            deployment = schedule_deployment_retry(
                deployment,
                exc,
                attempt=decision.attempt,
                max_attempts=decision.max_attempts,
                delay_seconds=decision.delay_seconds,
                retry_after=decision.retry_after,
            )
            broadcast_deployment(deployment, "retrying", message=deployment.message)
            raise self.retry(exc=exc, countdown=decision.delay_seconds) from exc
        deployment = fail_deployment(
            deployment,
            exc,
            attempts=decision.attempt,
            max_attempts=decision.max_attempts,
        )
        broadcast_deployment(deployment, "failed", message=str(exc))
        raise
    finally:
        if connector is not None:
            connector.close()

    broadcast_deployment(deployment, "drift_result", message=deployment.message)
    return {
        "status": deployment.status,
        "deployment_id": str(deployment.pk),
        "drift": deployment.drift.get("detected", False),
    }


@shared_task
def sync_all_deployments() -> dict:
    deployments = queue_all_drift_checks()
    for deployment in deployments:
        check_deployment_drift.delay(str(deployment.pk))
    return {"queued": len(deployments)}


@shared_task
def verify_wiz_contract() -> dict:
    """Scheduled read-only Wiz Defend contract check with persisted result."""
    if not settings.PANOPTES_WIZ_ENABLED:
        return {"status": "skipped", "reason": "wiz disabled"}
    try:
        check = verify_connector_contract()
    except ConnectorError as exc:
        return {"status": "error", "error": str(exc)}
    return {
        "status": "ok" if check.ok else "drift",
        "check_id": str(check.pk),
        "issue_count": len(check.issues),
    }
