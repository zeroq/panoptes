import asyncio
import json
from io import StringIO

import pytest
from asgiref.testing import ApplicationCommunicator
from channels.layers import get_channel_layer
from channels.routing import URLRouter
from django.core.management import call_command
from django.db import IntegrityError, transaction
from django.urls import reverse

from panoptes.accounts.models import AuditLog
from panoptes.connectors.base import (
    ConnectorRateLimitError,
    ConnectorResponseError,
    ConnectorTransientError,
    DeploymentResult,
    RemoteRuleState,
)
from panoptes.deployments import services
from panoptes.deployments.drift import compare_remote_state
from panoptes.deployments.errors import DeploymentConflict
from panoptes.deployments.models import (
    Deployment,
    DeploymentAction,
    DeploymentState,
    DeploymentStatus,
    DeploymentTarget,
    TargetEnvironment,
)
from panoptes.deployments.progress import deployment_group_name
from panoptes.deployments.retry import classify_failure
from panoptes.deployments.routing import websocket_urlpatterns
from panoptes.deployments.tasks import check_deployment_drift, deploy_rule_deployment
from panoptes.rules.metadata import annotate_payload
from panoptes.rules.models import Platform, Severity
from panoptes.rules.services import create_rule, create_rule_version

pytestmark = pytest.mark.django_db

SHA = "b" * 40


@pytest.fixture
def rule(engineer_user):
    return create_rule(
        name="Suspicious curl",
        platform=Platform.WIZ_DEFEND,
        severity=Severity.HIGH,
        description="Detects curl execution",
        tags=["runtime"],
        created_by=engineer_user,
    )


@pytest.fixture
def version(rule, engineer_user):
    return create_rule_version(
        rule=rule,
        body="process.name = 'curl'",
        author=engineer_user,
        commit_sha=SHA,
    )


@pytest.fixture
def target():
    return DeploymentTarget.objects.create(
        platform=Platform.WIZ_DEFEND,
        name="Wiz Production",
        environment=TargetEnvironment.PRODUCTION,
    )


class FakeConnector:
    def __init__(self, remote_state):
        self.remote_state = remote_state
        self.deploy_calls = []
        self.status_calls = []
        self.closed = False

    def deploy_rule(self, rule_version, **kwargs):
        self.deploy_calls.append((rule_version, kwargs))
        return DeploymentResult(
            success=True,
            platform=str(Platform.WIZ_DEFEND),
            remote_id=self.remote_state.remote_id,
            status="updated",
            message="deployed",
            raw={"rule": {"id": self.remote_state.remote_id}},
        )

    def set_rule_status(self, remote_id, *, enabled):
        self.status_calls.append((remote_id, enabled))
        state = "enabled" if enabled else "disabled"
        return DeploymentResult(
            success=True,
            platform=str(Platform.WIZ_DEFEND),
            remote_id=remote_id,
            status=state,
            message=f"Wiz Defend rule {state}",
            raw={"id": remote_id},
        )

    def fetch_deployed_state(self, remote_id):
        return self.remote_state

    def close(self):
        self.closed = True


class FailingConnector(FakeConnector):
    def deploy_rule(self, rule_version, **kwargs):
        raise ConnectorTransientError("vendor timeout")


class FlakyConnector(FakeConnector):
    def __init__(self, remote_state, *, failures=1, error=None):
        super().__init__(remote_state)
        self.failures_remaining = failures
        self.error = error or ConnectorTransientError("vendor timeout")
        self.deploy_attempts = 0

    def deploy_rule(self, rule_version, **kwargs):
        self.deploy_attempts += 1
        if self.deploy_attempts <= self.failures_remaining:
            raise self.error
        return super().deploy_rule(rule_version, **kwargs)


class RateLimitedDriftConnector(FakeConnector):
    def __init__(self, remote_state, *, error, failures=1):
        super().__init__(remote_state)
        self.error = error
        self.failures_remaining = failures
        self.fetch_attempts = 0

    def fetch_deployed_state(self, remote_id):
        self.fetch_attempts += 1
        if self.fetch_attempts <= self.failures_remaining:
            raise self.error
        return super().fetch_deployed_state(remote_id)


class NonRetryableConnector(FakeConnector):
    def deploy_rule(self, rule_version, **kwargs):
        raise ConnectorResponseError("invalid payload", retryable=False)


class WebsocketCommunicator:
    def __init__(self, application, path):
        self.communicator = ApplicationCommunicator(
            application,
            {
                "type": "websocket",
                "path": path,
                "headers": [],
                "query_string": b"",
            },
        )

    @property
    def scope(self):
        return self.communicator.scope

    async def connect(self):
        await self.communicator.send_input({"type": "websocket.connect"})
        response = await self.communicator.receive_output()
        if response["type"] == "websocket.close":
            return (False, response.get("code", 1000))
        assert response["type"] == "websocket.accept"
        return (True, response.get("subprotocol", None))

    async def receive_json_from(self):
        response = await self.communicator.receive_output()
        assert response["type"] == "websocket.send"
        return json.loads(response["text"])

    async def disconnect(self):
        await self.communicator.send_input({"type": "websocket.disconnect"})


def matching_remote(rule_version, **overrides):
    rule = rule_version.rule
    payload = annotate_payload(
        rule_version=rule_version,
        description=rule.description,
        tags=rule.tags or (),
        include_tags=True,
    )
    values = {
        "remote_id": "remote-1",
        "platform": str(Platform.WIZ_DEFEND),
        "name": rule.name,
        "enabled": True,
        "status": "enabled",
        "description": payload.description,
        "body": rule_version.body,
        "tags": payload.tags,
    }
    values.update(overrides)
    return RemoteRuleState(**values)


def patch_connector(monkeypatch, connector):
    from panoptes.deployments import tasks

    events = []
    monkeypatch.setattr(tasks, "connector_for_target", lambda target: connector)
    monkeypatch.setattr(
        tasks,
        "broadcast_deployment",
        lambda deployment, event, **kwargs: events.append(event),
    )
    return events


def test_request_deploy_creates_pending_state(rule, version, target, engineer_user):
    deployment = services.request_deploy(
        rule=rule,
        target=target,
        rule_version=version,
        actor=engineer_user,
    )

    state = DeploymentState.objects.get(rule=rule, target=target)
    assert deployment.action == DeploymentAction.DEPLOY
    assert deployment.status == DeploymentStatus.PENDING
    assert deployment.previous_deployment is None
    assert state.status == DeploymentStatus.PENDING
    assert state.desired_enabled is True
    assert AuditLog.objects.filter(
        action="deployment.request", target_id=str(deployment.pk)
    ).exists()


def test_deploy_task_updates_state_and_audits(rule, version, target, engineer_user, monkeypatch):
    connector = FakeConnector(matching_remote(version))
    events = patch_connector(monkeypatch, connector)
    deployment = services.request_deploy(
        rule=rule,
        target=target,
        rule_version=version,
        actor=engineer_user,
    )

    result = deploy_rule_deployment.run(str(deployment.pk))

    deployment.refresh_from_db()
    state = DeploymentState.objects.get(rule=rule, target=target)
    assert result["status"] == DeploymentStatus.SYNCED
    assert deployment.status == DeploymentStatus.SYNCED
    assert deployment.remote_id == "remote-1"
    assert state.status == DeploymentStatus.SYNCED
    assert state.current_version == version
    assert state.remote_id == "remote-1"
    assert state.last_deployed_by == engineer_user
    assert connector.deploy_calls[0][1]["remote_id"] is None
    assert connector.closed is True
    assert events == ["started", "succeeded"]
    assert AuditLog.objects.filter(
        action="deployment.started", target_id=str(deployment.pk)
    ).exists()
    assert AuditLog.objects.filter(
        action="deployment.succeeded", target_id=str(deployment.pk)
    ).exists()


def test_deploy_task_failure_schedules_retry(rule, version, target, engineer_user, monkeypatch):
    connector = FailingConnector(matching_remote(version))
    events = patch_connector(monkeypatch, connector)
    deployment = services.request_deploy(
        rule=rule,
        target=target,
        rule_version=version,
        actor=engineer_user,
    )

    with pytest.raises(ConnectorTransientError):
        deploy_rule_deployment.run(str(deployment.pk))

    deployment.refresh_from_db()
    state = DeploymentState.objects.get(rule=rule, target=target)
    assert deployment.status == DeploymentStatus.PENDING
    assert "Retry 2/4 in 30s" in deployment.message
    assert "vendor timeout" in deployment.message
    assert state.status == DeploymentStatus.PENDING
    assert state.last_error == "vendor timeout"
    assert connector.closed is True
    assert events == ["started", "retrying"]
    retry = AuditLog.objects.get(action="deployment.retry", target_id=str(deployment.pk))
    assert retry.metadata["attempt"] == 1
    assert retry.metadata["max_attempts"] == 4
    assert retry.metadata["delay_seconds"] == 30.0
    assert retry.metadata["error_type"] == "ConnectorTransientError"
    assert retry.metadata["retryable"] is True
    assert not AuditLog.objects.filter(
        action="deployment.failed", target_id=str(deployment.pk)
    ).exists()


def test_retry_policy_uses_exponential_backoff_and_retry_after(settings):
    settings.PANOPTES_DEPLOYMENT_RETRY_MAX_ATTEMPTS = 4
    settings.PANOPTES_DEPLOYMENT_RETRY_BASE_SECONDS = 10
    settings.PANOPTES_DEPLOYMENT_RETRY_MAX_SECONDS = 25

    first = classify_failure(ConnectorTransientError("timeout"), attempt=1)
    second = classify_failure(ConnectorTransientError("timeout"), attempt=2)
    third = classify_failure(ConnectorTransientError("timeout"), attempt=3)
    limited = classify_failure(ConnectorRateLimitError("slow down", retry_after=120), attempt=1)
    exhausted = classify_failure(ConnectorTransientError("timeout"), attempt=4)
    fatal = classify_failure(ConnectorResponseError("bad request"), attempt=1)

    assert (first.should_retry, first.delay_seconds) == (True, 10.0)
    assert (second.should_retry, second.delay_seconds) == (True, 20.0)
    assert (third.should_retry, third.delay_seconds) == (True, 25.0)
    assert (limited.should_retry, limited.delay_seconds) == (True, 120.0)
    assert limited.retry_after == 120.0
    assert exhausted.should_retry is False
    assert exhausted.exhausted is True
    assert fatal.should_retry is False
    assert fatal.retryable is False


def test_deploy_task_retries_transient_failure_then_succeeds(
    rule, version, target, engineer_user, monkeypatch, settings
):
    settings.PANOPTES_DEPLOYMENT_RETRY_MAX_ATTEMPTS = 4
    settings.PANOPTES_DEPLOYMENT_RETRY_BASE_SECONDS = 5
    connector = FlakyConnector(matching_remote(version), failures=1)
    events = patch_connector(monkeypatch, connector)
    deployment = services.request_deploy(
        rule=rule,
        target=target,
        rule_version=version,
        actor=engineer_user,
    )

    result = deploy_rule_deployment.apply(args=[str(deployment.pk)])
    assert result.successful()

    deployment.refresh_from_db()
    state = DeploymentState.objects.get(rule=rule, target=target)
    assert deployment.status == DeploymentStatus.SYNCED
    assert state.status == DeploymentStatus.SYNCED
    assert state.current_version == version
    assert connector.deploy_attempts == 2
    assert events == ["started", "retrying", "started", "succeeded"]

    retries = list(AuditLog.objects.filter(action="deployment.retry", target_id=str(deployment.pk)))
    assert len(retries) == 1
    assert retries[0].metadata["attempt"] == 1
    assert retries[0].metadata["delay_seconds"] == 5.0
    started = list(
        AuditLog.objects.filter(action="deployment.started", target_id=str(deployment.pk))
    )
    assert sorted(entry.metadata["attempt"] for entry in started) == [1, 2]
    assert AuditLog.objects.filter(
        action="deployment.succeeded", target_id=str(deployment.pk)
    ).exists()
    assert not AuditLog.objects.filter(
        action="deployment.failed", target_id=str(deployment.pk)
    ).exists()


def test_deploy_task_exhausts_retries_and_fails(
    rule, version, target, engineer_user, monkeypatch, settings
):
    settings.PANOPTES_DEPLOYMENT_RETRY_MAX_ATTEMPTS = 3
    settings.PANOPTES_DEPLOYMENT_RETRY_BASE_SECONDS = 1
    connector = FlakyConnector(matching_remote(version), failures=10)
    patch_connector(monkeypatch, connector)
    deployment = services.request_deploy(
        rule=rule,
        target=target,
        rule_version=version,
        actor=engineer_user,
    )

    result = deploy_rule_deployment.apply(args=[str(deployment.pk)])
    assert result.failed()

    deployment.refresh_from_db()
    state = DeploymentState.objects.get(rule=rule, target=target)
    assert deployment.status == DeploymentStatus.FAILED
    assert deployment.message == "vendor timeout"
    assert state.status == DeploymentStatus.FAILED
    assert connector.deploy_attempts == 3
    retries = sorted(
        AuditLog.objects.filter(action="deployment.retry", target_id=str(deployment.pk)),
        key=lambda entry: entry.metadata["attempt"],
    )
    assert [entry.metadata["delay_seconds"] for entry in retries] == [1.0, 2.0]
    started = list(
        AuditLog.objects.filter(action="deployment.started", target_id=str(deployment.pk))
    )
    assert sorted(entry.metadata["attempt"] for entry in started) == [1, 2, 3]
    failed = AuditLog.objects.get(action="deployment.failed", target_id=str(deployment.pk))
    assert failed.metadata["attempts"] == 3
    assert failed.metadata["max_attempts"] == 3
    assert failed.metadata["retryable"] is True


def test_deploy_task_non_retryable_failure_is_immediate(
    rule, version, target, engineer_user, monkeypatch
):
    connector = NonRetryableConnector(matching_remote(version))
    events = patch_connector(monkeypatch, connector)
    deployment = services.request_deploy(
        rule=rule,
        target=target,
        rule_version=version,
        actor=engineer_user,
    )

    result = deploy_rule_deployment.apply(args=[str(deployment.pk)])
    assert result.failed()

    deployment.refresh_from_db()
    assert deployment.status == DeploymentStatus.FAILED
    assert not AuditLog.objects.filter(
        action="deployment.retry", target_id=str(deployment.pk)
    ).exists()
    assert (
        AuditLog.objects.filter(action="deployment.started", target_id=str(deployment.pk)).count()
        == 1
    )
    failed = AuditLog.objects.get(action="deployment.failed", target_id=str(deployment.pk))
    assert failed.metadata["retryable"] is False
    assert failed.metadata["attempts"] == 1
    assert events == ["started", "failed"]


def test_drift_task_honors_rate_limit_retry_after(
    rule, version, target, engineer_user, monkeypatch, settings
):
    settings.PANOPTES_DEPLOYMENT_RETRY_MAX_ATTEMPTS = 2
    connector = FakeConnector(matching_remote(version))
    patch_connector(monkeypatch, connector)
    deployed = services.request_deploy(
        rule=rule,
        target=target,
        rule_version=version,
        actor=engineer_user,
    )
    deploy_rule_deployment.run(str(deployed.pk))

    rate_limited = RateLimitedDriftConnector(
        matching_remote(version),
        error=ConnectorRateLimitError("too many requests", retry_after=120),
    )
    patch_connector(monkeypatch, rate_limited)
    drift = services.request_drift_check(rule=rule, target=target, actor=engineer_user)

    result = check_deployment_drift.apply(args=[str(drift.pk)])
    assert result.successful()

    drift.refresh_from_db()
    assert drift.status == DeploymentStatus.SYNCED
    assert rate_limited.fetch_attempts == 2
    retry = AuditLog.objects.get(action="deployment.retry", target_id=str(drift.pk))
    assert retry.metadata["delay_seconds"] == 120.0
    assert retry.metadata["retry_after"] == 120.0
    assert retry.metadata["max_attempts"] == 2


def test_rollback_references_previous_version_and_keeps_history(
    rule, version, target, engineer_user, monkeypatch
):
    connector = FakeConnector(matching_remote(version))
    patch_connector(monkeypatch, connector)
    first_deployment = services.request_deploy(
        rule=rule,
        target=target,
        rule_version=version,
        actor=engineer_user,
    )
    deploy_rule_deployment.run(str(first_deployment.pk))

    second_version = create_rule_version(
        rule=rule,
        body="process.name = 'wget'",
        bump="minor",
        author=engineer_user,
        commit_sha="c" * 40,
    )
    connector.remote_state = matching_remote(second_version)
    second_deployment = services.request_deploy(
        rule=rule,
        target=target,
        rule_version=second_version,
        actor=engineer_user,
    )
    deploy_rule_deployment.run(str(second_deployment.pk))

    connector.remote_state = matching_remote(version)
    rollback = services.request_rollback(
        rule=rule,
        target=target,
        rule_version=version,
        actor=engineer_user,
    )

    assert rollback.action == DeploymentAction.ROLLBACK
    assert rollback.rule_version == version
    assert rollback.rollback_of == second_deployment
    assert rollback.previous_deployment == second_deployment

    deploy_rule_deployment.run(str(rollback.pk))

    rollback.refresh_from_db()
    state = DeploymentState.objects.get(rule=rule, target=target)
    assert rollback.status == DeploymentStatus.SYNCED
    assert state.current_version == version
    assert Deployment.objects.filter(rule=rule, target=target).count() == 3
    assert AuditLog.objects.filter(action="deployment.request", target_id=str(rollback.pk)).exists()


def test_compare_remote_state_reports_fields(version):
    remote = matching_remote(
        version,
        name="Renamed elsewhere",
        body="changed query",
        tags=(),
        enabled=False,
    )

    report = compare_remote_state(version, remote, expected_enabled=True)

    assert report.detected is True
    assert {difference.field for difference in report.differences} == {
        "name",
        "query",
        "tags",
        "enabled",
    }


def test_compare_remote_state_accepts_tag_marker_fallback(version):
    remote = matching_remote(version)
    remote = RemoteRuleState(
        **{
            **remote.__dict__,
            "description": "Detects cu",
        }
    )

    report = compare_remote_state(version, remote, expected_enabled=True)

    assert report.detected is False


def test_drift_check_detects_drift(rule, version, target, engineer_user, monkeypatch):
    connector = FakeConnector(matching_remote(version))
    patch_connector(monkeypatch, connector)
    deployment = services.request_deploy(
        rule=rule,
        target=target,
        rule_version=version,
        actor=engineer_user,
    )
    deploy_rule_deployment.run(str(deployment.pk))

    connector.remote_state = matching_remote(version, body="process.name = 'nc'")
    drift_deployment = services.request_drift_check(rule=rule, target=target, actor=engineer_user)
    result = check_deployment_drift.run(str(drift_deployment.pk))

    state = DeploymentState.objects.get(rule=rule, target=target)
    drift_deployment.refresh_from_db()
    assert result["drift"] is True
    assert drift_deployment.status == DeploymentStatus.DRIFTED
    assert drift_deployment.drift["detected"] is True
    assert state.status == DeploymentStatus.DRIFTED
    assert state.drift["differences"][0]["field"] == "query"
    assert AuditLog.objects.filter(
        action="deployment.drift_check", target_id=str(drift_deployment.pk)
    ).exists()


def test_drift_check_synced_state_clears_drift(rule, version, target, engineer_user, monkeypatch):
    connector = FakeConnector(matching_remote(version))
    patch_connector(monkeypatch, connector)
    deployment = services.request_deploy(
        rule=rule,
        target=target,
        rule_version=version,
        actor=engineer_user,
    )
    deploy_rule_deployment.run(str(deployment.pk))

    state = DeploymentState.objects.get(rule=rule, target=target)
    state.drift = {"detected": True, "differences": [{"field": "query"}]}
    state.status = DeploymentStatus.DRIFTED
    state.save()

    drift_deployment = services.request_drift_check(rule=rule, target=target, actor=engineer_user)
    check_deployment_drift.run(str(drift_deployment.pk))

    state.refresh_from_db()
    assert state.status == DeploymentStatus.SYNCED
    assert state.drift == {}
    assert state.last_checked_at is not None


def test_duplicate_deploy_rejected_while_pending(rule, version, target, engineer_user):
    first = services.request_deploy(
        rule=rule,
        target=target,
        rule_version=version,
        actor=engineer_user,
    )

    with pytest.raises(DeploymentConflict, match="A deploy is already pending"):
        services.request_deploy(
            rule=rule,
            target=target,
            rule_version=version,
            actor=engineer_user,
        )

    assert Deployment.objects.filter(rule=rule, target=target).count() == 1
    assert AuditLog.objects.filter(action="deployment.request").count() == 1
    state = DeploymentState.objects.get(rule=rule, target=target)
    assert state.status == DeploymentStatus.PENDING
    first.refresh_from_db()
    assert first.status == DeploymentStatus.PENDING


def test_rollback_rejected_while_deployment_running(rule, version, target, engineer_user):
    first = services.request_deploy(
        rule=rule,
        target=target,
        rule_version=version,
        actor=engineer_user,
    )
    services.mark_running(first)

    with pytest.raises(DeploymentConflict, match="A deploy is already in progress"):
        services.request_rollback(
            rule=rule,
            target=target,
            rule_version=version,
            actor=engineer_user,
        )

    assert Deployment.objects.filter(rule=rule, target=target).count() == 1
    state = DeploymentState.objects.get(rule=rule, target=target)
    assert state.status == DeploymentStatus.RUNNING


def test_drift_check_rejected_while_request_active(rule, version, target, engineer_user):
    services.request_deploy(
        rule=rule,
        target=target,
        rule_version=version,
        actor=engineer_user,
    )
    state = DeploymentState.objects.get(rule=rule, target=target)
    state.remote_id = "remote-1"
    state.current_version = version
    state.save(update_fields=["remote_id", "current_version"])

    with pytest.raises(DeploymentConflict, match="A deploy is already pending"):
        services.request_drift_check(rule=rule, target=target, actor=engineer_user)

    assert Deployment.objects.filter(rule=rule, target=target).count() == 1


def test_duplicate_drift_check_rejected_until_terminal(rule, version, target, engineer_user):
    state = DeploymentState.objects.create(
        rule=rule,
        target=target,
        current_version=version,
        remote_id="remote-1",
        status=DeploymentStatus.SYNCED,
    )
    first = services.request_drift_check(rule=rule, target=target, actor=engineer_user)

    with pytest.raises(DeploymentConflict, match="A drift check is already pending"):
        services.request_drift_check(rule=rule, target=target, actor=engineer_user)

    services.fail_deployment(first, ConnectorTransientError("vendor timeout"))
    state.refresh_from_db()
    assert state.status == DeploymentStatus.FAILED
    second = services.request_drift_check(rule=rule, target=target, actor=engineer_user)
    assert second.status == DeploymentStatus.PENDING
    assert Deployment.objects.filter(rule=rule, target=target).count() == 2


def test_request_allowed_after_failed_deployment(rule, version, target, engineer_user):
    first = services.request_deploy(
        rule=rule,
        target=target,
        rule_version=version,
        actor=engineer_user,
    )
    services.fail_deployment(first, ConnectorTransientError("vendor timeout"))

    second = services.request_deploy(
        rule=rule,
        target=target,
        rule_version=version,
        actor=engineer_user,
    )

    assert second.pk != first.pk
    assert Deployment.objects.filter(rule=rule, target=target).count() == 2
    assert AuditLog.objects.filter(action="deployment.request").count() == 2


def test_queue_all_drift_checks_skips_busy_target(rule, version, target, engineer_user):
    state = DeploymentState.objects.create(
        rule=rule,
        target=target,
        current_version=version,
        remote_id="remote-1",
        status=DeploymentStatus.SYNCED,
    )
    services.request_drift_check(rule=rule, target=target, actor=engineer_user)

    queued = services.queue_all_drift_checks()

    assert queued == []
    state.refresh_from_db()
    assert state.status == DeploymentStatus.PENDING


def test_database_rejects_second_active_deployment(rule, version, target, engineer_user):
    services.request_deploy(
        rule=rule,
        target=target,
        rule_version=version,
        actor=engineer_user,
    )

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            Deployment.objects.create(
                rule=rule,
                rule_version=version,
                target=target,
                action=DeploymentAction.DEPLOY,
                status=DeploymentStatus.RUNNING,
            )


def test_deployment_history_cannot_be_deleted(rule, version, target, engineer_user):
    deployment = services.request_deploy(
        rule=rule,
        target=target,
        rule_version=version,
        actor=engineer_user,
    )

    with pytest.raises(ValueError):
        deployment.delete()


def test_deploy_view_queues_task(rule, version, target, engineer_user, client, monkeypatch):
    queued = []
    monkeypatch.setattr(
        "panoptes.deployments.views.deploy_rule_deployment.delay",
        lambda deployment_id: queued.append(deployment_id),
    )
    client.force_login(engineer_user)

    response = client.post(
        reverse("deployments:deploy", args=[rule.pk]),
        {"target_id": str(target.pk), "version_id": str(version.pk)},
    )

    deployment = Deployment.objects.get(rule=rule, target=target)
    assert response.status_code == 302
    assert queued == [str(deployment.pk)]
    assert deployment.status == DeploymentStatus.PENDING


def test_deploy_view_requires_engineer(rule, version, target, viewer_user, client):
    client.force_login(viewer_user)

    response = client.post(
        reverse("deployments:deploy", args=[rule.pk]),
        {"target_id": str(target.pk), "version_id": str(version.pk)},
    )

    assert response.status_code == 403
    assert Deployment.objects.count() == 0


def test_deployment_detail_renders_progress(rule, version, target, engineer_user, client):
    deployment = services.request_deploy(
        rule=rule,
        target=target,
        rule_version=version,
        actor=engineer_user,
    )
    client.force_login(engineer_user)

    response = client.get(reverse("deployments:detail", args=[deployment.pk]))

    assert response.status_code == 200
    assert b"Deployment" in response.content
    assert str(deployment.pk).encode() in response.content


@pytest.mark.django_db(transaction=True)
def test_check_drift_command_queues_deployed_targets(
    rule, version, target, engineer_user, monkeypatch
):
    DeploymentState.objects.create(
        rule=rule,
        target=target,
        current_version=version,
        remote_id="remote-1",
        status=DeploymentStatus.SYNCED,
    )
    queued = []
    monkeypatch.setattr(
        "panoptes.deployments.management.commands.panoptes_check_drift.check_deployment_drift.delay",
        lambda deployment_id: queued.append(deployment_id),
    )

    dry_run_output = StringIO()
    call_command("panoptes_check_drift", dry_run=True, stdout=dry_run_output)
    assert "would queue: 1" in dry_run_output.getvalue()
    assert Deployment.objects.count() == 0

    output = StringIO()
    call_command("panoptes_check_drift", stdout=output)

    assert "queued: 1" in output.getvalue()
    assert len(queued) == 1
    assert Deployment.objects.filter(action=DeploymentAction.DRIFT_CHECK).count() == 1


@pytest.mark.django_db(transaction=True)
def test_websocket_consumer_requires_authentication(version, target, engineer_user):
    deployment = services.request_deploy(
        rule=version.rule,
        target=target,
        rule_version=version,
        actor=engineer_user,
    )

    async def run():
        communicator = WebsocketCommunicator(
            URLRouter(websocket_urlpatterns),
            f"/ws/deployments/{deployment.pk}/",
        )
        connected, _ = await communicator.connect()
        assert connected is False
        await communicator.disconnect()

    asyncio.run(run())


@pytest.mark.django_db(transaction=True)
def test_websocket_consumer_sends_snapshot_and_progress(version, target, engineer_user):
    deployment = services.request_deploy(
        rule=version.rule,
        target=target,
        rule_version=version,
        actor=engineer_user,
    )

    async def run():
        communicator = WebsocketCommunicator(
            URLRouter(websocket_urlpatterns),
            f"/ws/deployments/{deployment.pk}/",
        )
        communicator.scope["user"] = engineer_user
        connected, _ = await communicator.connect()
        assert connected is True
        snapshot = await communicator.receive_json_from()
        assert snapshot["event"] == "snapshot"
        assert snapshot["deployment_id"] == str(deployment.pk)

        await get_channel_layer().group_send(
            deployment_group_name(deployment.pk),
            {
                "type": "deployment.progress",
                "payload": {"event": "succeeded", "status": "synced", "terminal": True},
            },
        )
        event = await communicator.receive_json_from()
        assert event["event"] == "succeeded"
        await communicator.disconnect()

    asyncio.run(run())


@pytest.mark.django_db(transaction=True)
def test_deploy_view_blocks_archived_rule(rule, engineer_user, client, target, version):
    """Deploy request for an archived rule must be blocked."""
    from panoptes.rules.services import archive_rule

    # Archive the rule
    archive_rule(rule=rule, actor=engineer_user)

    client.force_login(engineer_user)

    response = client.post(
        reverse("deployments:deploy", args=[rule.pk]),
        {"target_id": str(target.pk), "version_id": str(version.pk)},
    )

    assert response.status_code == 302
    # No deployment row should be created
    assert Deployment.objects.filter(rule=rule, target=target).count() == 0


@pytest.mark.django_db(transaction=True)
def test_rollback_view_blocks_archived_rule(rule, engineer_user, client, target, version):
    """Rollback request for an archived rule must be blocked."""
    from panoptes.rules.services import archive_rule

    # Archive the rule
    archive_rule(rule=rule, actor=engineer_user)

    client.force_login(engineer_user)

    response = client.post(
        reverse("deployments:rollback", args=[rule.pk]),
        {"target_id": str(target.pk), "version_id": str(version.pk)},
    )

    assert response.status_code == 302
    # No deployment row should be created
    assert Deployment.objects.filter(rule=rule, target=target).count() == 0


def test_deploy_service_blocks_archived_rule(rule, version, target, engineer_user):
    from panoptes.rules.services import archive_rule

    # Archive the rule
    archive_rule(rule=rule, actor=engineer_user)

    with pytest.raises(DeploymentConflict, match="Cannot perform this action on an archived rule"):
        services.request_deploy(
            rule=rule,
            target=target,
            rule_version=version,
            actor=engineer_user,
        )


def test_rollback_service_blocks_archived_rule(rule, version, target, engineer_user):
    from panoptes.rules.services import archive_rule

    # Archive the rule
    archive_rule(rule=rule, actor=engineer_user)

    with pytest.raises(DeploymentConflict, match="Cannot perform this action on an archived rule"):
        services.request_rollback(
            rule=rule,
            target=target,
            rule_version=version,
            actor=engineer_user,
        )


def test_drift_check_allowed_for_archived_rule(rule, version, target, engineer_user):
    from panoptes.rules.services import archive_rule

    state = DeploymentState.objects.create(
        rule=rule,
        target=target,
        current_version=version,
        remote_id="remote-1",
        status=DeploymentStatus.SYNCED,
    )
    archive_rule(rule=rule, actor=engineer_user)

    deployment = services.request_drift_check(rule=rule, target=target, actor=engineer_user)

    assert deployment.action == DeploymentAction.DRIFT_CHECK
    state.refresh_from_db()
    assert state.status == DeploymentStatus.PENDING


@pytest.mark.django_db(transaction=True)
def test_deploy_service_allows_non_archived_rule(rule, version, target, engineer_user):
    # Rule starts as DRAFT (not archived), so deploy should succeed
    # Clean up any existing deployments for this rule/target
    Deployment.objects.filter(rule=rule, target=target).delete()
    DeploymentState.objects.filter(rule=rule, target=target).delete()

    deployment = services.request_deploy(
        rule=rule,
        target=target,
        rule_version=version,
        actor=engineer_user,
    )

    assert deployment.status == DeploymentStatus.PENDING
    assert Deployment.objects.filter(rule=rule, target=target).count() == 1


def test_deploy_task_audits_payload_trimming(rule, version, target, engineer_user, monkeypatch):
    class TrimmingConnector(FakeConnector):
        def deploy_rule(self, rule_version, **kwargs):
            return DeploymentResult(
                success=True,
                platform=str(Platform.WIZ_DEFEND),
                remote_id="remote-1",
                status="updated",
                message="deployed (description truncated; 2 tag(s) dropped)",
                description_truncated=True,
                original_description_length=5000,
                dropped_tags=("c", "d"),
            )

    connector = TrimmingConnector(matching_remote(version))
    patch_connector(monkeypatch, connector)
    deployment = services.request_deploy(
        rule=rule,
        target=target,
        rule_version=version,
        actor=engineer_user,
    )

    deploy_rule_deployment.run(str(deployment.pk))

    audit = AuditLog.objects.get(action="deployment.succeeded", target_id=str(deployment.pk))
    assert audit.metadata["description_truncated"] is True
    assert audit.metadata["original_description_length"] == 5000
    assert audit.metadata["dropped_tags"] == ["c", "d"]
    assert audit.metadata["dropped_tag_count"] == 2


def test_rule_detail_warns_when_payload_limits_will_trim(target, engineer_user, client):
    rule = create_rule(
        name="Long Wiz rule",
        platform=Platform.WIZ_DEFEND,
        severity=Severity.HIGH,
        description="x" * 2000,
        tags=[f"tag-{index:02d}" for index in range(52)],
        created_by=engineer_user,
    )
    create_rule_version(
        rule=rule,
        body="process.name = 'curl'",
        commit_sha=SHA,
    )
    client.force_login(engineer_user)

    response = client.get(reverse("rules:detail", args=[rule.pk]))

    content = " ".join(response.content.decode().split())
    fit = response.context["payload_fit"]
    assert response.status_code == 200
    assert fit.changed is True
    assert fit.description_truncated is True
    assert fit.description_length <= 1024
    assert "Payload limits will trim the pushed rule" in content
    assert (
        f"Description will be truncated from {fit.original_description_length} "
        f"to {fit.description_length} characters (limit 1024)."
    ) in content
    assert "3 tags will be dropped (limit 50): tag-49, tag-50, tag-51" in content


def test_rule_detail_hides_payload_warning_within_limits(
    rule, version, target, engineer_user, client
):
    client.force_login(engineer_user)

    response = client.get(reverse("rules:detail", args=[rule.pk]))

    content = response.content.decode()
    assert response.status_code == 200
    assert response.context["payload_fit"].changed is False
    assert "Payload limits will trim the pushed rule" not in content


@pytest.mark.django_db
def test_request_disable_disables_archived_rule_and_records_history(
    rule, version, target, engineer_user, monkeypatch
):
    from panoptes.rules.services import archive_rule

    connector = FakeConnector(matching_remote(version))
    patch_connector(monkeypatch, connector)
    deploy = services.request_deploy(
        rule=rule,
        target=target,
        rule_version=version,
        actor=engineer_user,
    )
    deploy_rule_deployment.run(str(deploy.pk))
    archive_rule(rule=rule, actor=engineer_user)

    disable = services.request_disable(
        rule=rule,
        target=target,
        actor=engineer_user,
        message="Disable deployment when archiving rule",
    )

    assert disable.action == DeploymentAction.DISABLE
    assert disable.enabled is False
    assert disable.status == DeploymentStatus.PENDING
    state = DeploymentState.objects.get(rule=rule, target=target)
    assert state.status == DeploymentStatus.PENDING
    assert state.desired_enabled is False

    result = deploy_rule_deployment.run(str(disable.pk))

    disable.refresh_from_db()
    state.refresh_from_db()
    assert result["status"] == DeploymentStatus.DISABLED
    assert disable.status == DeploymentStatus.DISABLED
    assert state.status == DeploymentStatus.DISABLED
    assert state.desired_enabled is False
    assert state.current_version == version
    assert connector.status_calls == [("remote-1", False)]
    audit = AuditLog.objects.get(action="deployment.succeeded", target_id=str(disable.pk))
    assert audit.metadata["action"] == DeploymentAction.DISABLE
    assert audit.metadata["enabled"] is False
    assert Deployment.objects.filter(rule=rule, target=target).count() == 2


@pytest.mark.django_db
def test_request_disable_requires_remote_deployment(rule, target, engineer_user):
    with pytest.raises(DeploymentConflict, match="no remote deployment to disable"):
        services.request_disable(rule=rule, target=target, actor=engineer_user)


@pytest.mark.django_db
def test_archive_view_queues_disable_per_deployed_target(
    rule, version, target, engineer_user, client, monkeypatch
):
    connector = FakeConnector(matching_remote(version))
    patch_connector(monkeypatch, connector)
    deploy = services.request_deploy(
        rule=rule,
        target=target,
        rule_version=version,
        actor=engineer_user,
    )
    deploy_rule_deployment.run(str(deploy.pk))
    undeployed_target = DeploymentTarget.objects.create(
        platform=Platform.WIZ_DEFEND,
        name="Wiz Test",
        environment=TargetEnvironment.TEST,
    )
    queued = []
    monkeypatch.setattr(
        "panoptes.rules.views.deploy_rule_deployment.delay",
        lambda deployment_id: queued.append(deployment_id),
    )
    client.force_login(engineer_user)

    response = client.post(
        reverse("rules:archive", args=[rule.pk]),
        {"disable_deployments": "1"},
    )

    assert response.status_code == 302
    rule.refresh_from_db()
    assert rule.status == "archived"
    disable = Deployment.objects.get(rule=rule, action=DeploymentAction.DISABLE)
    assert disable.target == target
    assert disable.status == DeploymentStatus.PENDING
    assert disable.enabled is False
    assert queued == [str(disable.pk)]
    assert not Deployment.objects.filter(rule=rule, target=undeployed_target).exists()


@pytest.mark.django_db
def test_archive_view_without_option_does_not_queue_disable(
    rule, version, target, engineer_user, client, monkeypatch
):
    connector = FakeConnector(matching_remote(version))
    patch_connector(monkeypatch, connector)
    deploy = services.request_deploy(
        rule=rule,
        target=target,
        rule_version=version,
        actor=engineer_user,
    )
    deploy_rule_deployment.run(str(deploy.pk))
    queued = []
    monkeypatch.setattr(
        "panoptes.rules.views.deploy_rule_deployment.delay",
        lambda deployment_id: queued.append(deployment_id),
    )
    client.force_login(engineer_user)

    response = client.post(reverse("rules:archive", args=[rule.pk]))

    assert response.status_code == 302
    rule.refresh_from_db()
    assert rule.status == "archived"
    assert queued == []
    assert not Deployment.objects.filter(rule=rule, action=DeploymentAction.DISABLE).exists()


@pytest.mark.django_db
def test_rule_detail_offers_disable_option_for_deployed_targets(
    rule, version, target, engineer_user, client, monkeypatch
):
    connector = FakeConnector(matching_remote(version))
    patch_connector(monkeypatch, connector)
    deploy = services.request_deploy(
        rule=rule,
        target=target,
        rule_version=version,
        actor=engineer_user,
    )
    deploy_rule_deployment.run(str(deploy.pk))
    client.force_login(engineer_user)

    response = client.get(reverse("rules:detail", args=[rule.pk]))

    content = " ".join(response.content.decode().split())
    assert response.status_code == 200
    assert response.context["deployed_target_count"] == 1
    assert "Also disable active deployments (1 target)" in content
    assert 'name="disable_deployments"' in content
