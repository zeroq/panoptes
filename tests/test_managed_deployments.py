from dataclasses import replace

import pytest
from django.urls import reverse

from panoptes.accounts.models import AuditLog
from panoptes.connectors.base import DeploymentResult, RemoteRuleState
from panoptes.deployments import services
from panoptes.deployments.errors import DeploymentConflict
from panoptes.deployments.models import (
    Deployment,
    DeploymentAction,
    DeploymentState,
    DeploymentStatus,
    DeploymentTarget,
)
from panoptes.deployments.tasks import check_deployment_drift, deploy_rule_deployment
from panoptes.rules.models import Platform, Severity
from panoptes.rules.services import create_rule

pytestmark = pytest.mark.django_db

REMOTE_ID = "managed-rule-1"


@pytest.fixture
def managed_rule(engineer_user):
    return create_rule(
        name="Built-in Wiz rule",
        platform=Platform.WIZ_DEFEND,
        severity=Severity.HIGH,
        created_by=engineer_user,
    )


@pytest.fixture
def target():
    return DeploymentTarget.objects.create(
        platform=Platform.WIZ_DEFEND,
        name="Wiz Production",
        environment="production",
    )


def managed_state(**overrides):
    values = {
        "remote_id": REMOTE_ID,
        "platform": str(Platform.WIZ_DEFEND),
        "name": "Built-in Wiz rule",
        "enabled": True,
        "status": "enabled",
        "kind": "managed",
        "generate_issue": True,
        "scope_exclusions": ("resource-1",),
    }
    values.update(overrides)
    return RemoteRuleState(**values)


class FakeManagedConnector:
    def __init__(self, remote_state):
        self.remote_state = remote_state
        self.update_calls = []
        self.fetch_calls = []
        self.closed = False

    def update_managed_override(
        self,
        remote_id,
        *,
        enabled=None,
        generate_issue=None,
        scope_exclusions=None,
    ):
        call = {
            "remote_id": remote_id,
            "enabled": enabled,
            "generate_issue": generate_issue,
            "scope_exclusions": scope_exclusions,
        }
        self.update_calls.append(call)
        updates = {}
        if enabled is not None:
            updates["enabled"] = enabled
        if generate_issue is not None:
            updates["generate_issue"] = generate_issue
        if scope_exclusions is not None:
            updates["scope_exclusions"] = tuple(scope_exclusions)
        self.remote_state = replace(self.remote_state, **updates)
        return DeploymentResult(
            success=True,
            platform=str(Platform.WIZ_DEFEND),
            remote_id=remote_id,
            status="updated",
            message="managed override updated",
            raw={"rule": {"id": remote_id}},
        )

    def fetch_deployed_state(self, remote_id):
        self.fetch_calls.append(remote_id)
        return self.remote_state

    def close(self):
        self.closed = True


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


def test_managed_deploy_persists_override_and_uses_connector(
    managed_rule, target, engineer_user, monkeypatch
):
    connector = FakeManagedConnector(managed_state())
    events = patch_connector(monkeypatch, connector)

    deployment = services.request_managed_override(
        rule=managed_rule,
        target=target,
        remote_id=REMOTE_ID,
        enabled=True,
        generate_issue=True,
        scope_exclusions=["resource-1", "resource-1"],
        actor=engineer_user,
    )

    assert deployment.rule_version is None
    assert deployment.remote_kind == "managed"
    assert deployment.action == DeploymentAction.DEPLOY
    state = DeploymentState.objects.get(rule=managed_rule, target=target)
    assert state.remote_kind == "managed"
    assert state.remote_id == REMOTE_ID
    assert state.current_version is None
    assert state.desired_enabled is True
    assert state.desired_generate_issue is True
    assert state.desired_scope_exclusions == ["resource-1"]

    result = deploy_rule_deployment.run(str(deployment.pk))

    deployment.refresh_from_db()
    state.refresh_from_db()
    assert result["status"] == DeploymentStatus.SYNCED
    assert deployment.status == DeploymentStatus.SYNCED
    assert state.status == DeploymentStatus.SYNCED
    assert state.current_version is None
    assert connector.update_calls == [
        {
            "remote_id": REMOTE_ID,
            "enabled": True,
            "generate_issue": True,
            "scope_exclusions": ["resource-1"],
        }
    ]
    assert connector.fetch_calls == [REMOTE_ID]
    assert connector.closed is True
    assert events == ["started", "succeeded"]
    request_audit = AuditLog.objects.get(action="deployment.request", target_id=str(deployment.pk))
    assert request_audit.metadata["remote_kind"] == "managed"
    assert request_audit.metadata["scope_exclusions"] == ["resource-1"]
    succeeded = AuditLog.objects.get(action="deployment.succeeded", target_id=str(deployment.pk))
    assert succeeded.metadata["remote_kind"] == "managed"


def test_managed_deploy_disabled_state_is_preserved(
    managed_rule, target, engineer_user, monkeypatch
):
    connector = FakeManagedConnector(
        managed_state(enabled=False, generate_issue=True, scope_exclusions=())
    )
    patch_connector(monkeypatch, connector)
    deployment = services.request_managed_override(
        rule=managed_rule,
        target=target,
        remote_id=REMOTE_ID,
        enabled=False,
        generate_issue=True,
        scope_exclusions=[],
        actor=engineer_user,
    )

    deploy_rule_deployment.run(str(deployment.pk))

    deployment.refresh_from_db()
    state = DeploymentState.objects.get(rule=managed_rule, target=target)
    assert connector.update_calls[0]["enabled"] is False
    assert deployment.status == DeploymentStatus.DISABLED
    assert state.status == DeploymentStatus.DISABLED
    assert state.desired_enabled is False

    drift = services.request_drift_check(rule=managed_rule, target=target, actor=engineer_user)
    check_deployment_drift.run(str(drift.pk))
    drift.refresh_from_db()
    state.refresh_from_db()
    assert drift.drift["detected"] is False
    assert drift.status == DeploymentStatus.DISABLED
    assert state.status == DeploymentStatus.DISABLED


def test_managed_override_update_can_clear_scope_exclusions(
    managed_rule, target, engineer_user, monkeypatch
):
    connector = FakeManagedConnector(managed_state(scope_exclusions=("resource-1",)))
    patch_connector(monkeypatch, connector)
    first = services.request_managed_override(
        rule=managed_rule,
        target=target,
        remote_id=REMOTE_ID,
        enabled=True,
        generate_issue=True,
        scope_exclusions=["resource-1"],
        actor=engineer_user,
    )
    deploy_rule_deployment.run(str(first.pk))

    second = services.request_managed_override(
        rule=managed_rule,
        target=target,
        remote_id=REMOTE_ID,
        enabled=True,
        generate_issue=True,
        scope_exclusions=[],
        actor=engineer_user,
    )
    deploy_rule_deployment.run(str(second.pk))

    state = DeploymentState.objects.get(rule=managed_rule, target=target)
    assert state.desired_scope_exclusions == []
    assert connector.update_calls[-1]["scope_exclusions"] == []


def test_managed_drift_check_uses_override_comparison(
    managed_rule, target, engineer_user, monkeypatch
):
    connector = FakeManagedConnector(managed_state())
    patch_connector(monkeypatch, connector)
    deployment = services.request_managed_override(
        rule=managed_rule,
        target=target,
        remote_id=REMOTE_ID,
        enabled=True,
        generate_issue=True,
        scope_exclusions=["resource-1"],
        actor=engineer_user,
    )
    deploy_rule_deployment.run(str(deployment.pk))

    connector.remote_state = managed_state(
        enabled=False,
        generate_issue=False,
        scope_exclusions=("resource-2",),
    )
    drift = services.request_drift_check(rule=managed_rule, target=target, actor=engineer_user)
    assert drift.rule_version is None
    assert drift.remote_kind == "managed"
    result = check_deployment_drift.run(str(drift.pk))

    drift.refresh_from_db()
    state = DeploymentState.objects.get(rule=managed_rule, target=target)
    assert result["drift"] is True
    assert drift.status == DeploymentStatus.DRIFTED
    assert state.status == DeploymentStatus.DRIFTED
    assert {item["field"] for item in drift.drift["differences"]} == {
        "enabled",
        "generate_issue",
        "scope_exclusions",
    }

    connector.remote_state = managed_state()
    drift_ok = services.request_drift_check(rule=managed_rule, target=target, actor=engineer_user)
    check_deployment_drift.run(str(drift_ok.pk))
    drift_ok.refresh_from_db()
    state.refresh_from_db()
    assert drift_ok.drift["detected"] is False
    assert drift_ok.status == DeploymentStatus.SYNCED
    assert state.status == DeploymentStatus.SYNCED


def test_managed_rollback_restores_previous_override(
    managed_rule, target, engineer_user, monkeypatch
):
    connector = FakeManagedConnector(managed_state())
    patch_connector(monkeypatch, connector)
    first = services.request_managed_override(
        rule=managed_rule,
        target=target,
        remote_id=REMOTE_ID,
        enabled=True,
        generate_issue=True,
        scope_exclusions=["resource-1"],
        actor=engineer_user,
    )
    deploy_rule_deployment.run(str(first.pk))
    second = services.request_managed_override(
        rule=managed_rule,
        target=target,
        remote_id=REMOTE_ID,
        enabled=False,
        generate_issue=False,
        scope_exclusions=["resource-2"],
        actor=engineer_user,
    )
    deploy_rule_deployment.run(str(second.pk))

    rollback = services.request_managed_rollback(
        rule=managed_rule, target=target, actor=engineer_user
    )

    assert rollback.action == DeploymentAction.ROLLBACK
    assert rollback.rule_version is None
    assert rollback.rollback_of == second
    assert rollback.previous_deployment == second
    assert rollback.enabled is True
    assert rollback.generate_issue is True
    assert rollback.scope_exclusions == ["resource-1"]

    deploy_rule_deployment.run(str(rollback.pk))

    rollback.refresh_from_db()
    state = DeploymentState.objects.get(rule=managed_rule, target=target)
    assert rollback.status == DeploymentStatus.SYNCED
    assert state.status == DeploymentStatus.SYNCED
    assert state.desired_enabled is True
    assert state.desired_generate_issue is True
    assert state.desired_scope_exclusions == ["resource-1"]
    assert connector.update_calls[-1] == {
        "remote_id": REMOTE_ID,
        "enabled": True,
        "generate_issue": True,
        "scope_exclusions": ["resource-1"],
    }
    assert Deployment.objects.filter(rule=managed_rule, target=target).count() == 3


def test_managed_rollback_requires_previous_override(
    managed_rule, target, engineer_user, monkeypatch
):
    connector = FakeManagedConnector(managed_state())
    patch_connector(monkeypatch, connector)
    deployment = services.request_managed_override(
        rule=managed_rule,
        target=target,
        remote_id=REMOTE_ID,
        enabled=True,
        generate_issue=True,
        scope_exclusions=[],
        actor=engineer_user,
    )
    deploy_rule_deployment.run(str(deployment.pk))

    with pytest.raises(DeploymentConflict, match="No previous managed override"):
        services.request_managed_rollback(rule=managed_rule, target=target, actor=engineer_user)


def test_managed_override_conflicts_with_custom_state(managed_rule, target, engineer_user):
    version = managed_rule.versions.create(
        major=0, minor=1, patch=0, body="process.name = 'curl'", commit_sha="a" * 40
    )
    DeploymentState.objects.create(
        rule=managed_rule,
        target=target,
        current_version=version,
        remote_kind="custom",
        remote_id="custom-1",
    )

    with pytest.raises(DeploymentConflict, match="already tracking a custom deployment"):
        services.request_managed_override(
            rule=managed_rule,
            target=target,
            remote_id=REMOTE_ID,
            enabled=True,
            actor=engineer_user,
        )


def test_managed_override_view_queues_update_and_audits(
    managed_rule, target, engineer_user, client, monkeypatch
):
    queued = []
    monkeypatch.setattr(
        "panoptes.deployments.views.deploy_rule_deployment.delay",
        lambda deployment_id: queued.append(deployment_id),
    )
    client.force_login(engineer_user)

    response = client.post(
        reverse("deployments:managed_override", args=[managed_rule.pk]),
        {
            "target_id": str(target.pk),
            "remote_id": REMOTE_ID,
            "enabled": "on",
            "generate_issue": "on",
            "scope_exclusions": "resource-1, resource-2\nresource-1",
        },
    )

    deployment = Deployment.objects.get(rule=managed_rule, target=target)
    state = DeploymentState.objects.get(rule=managed_rule, target=target)
    assert response.status_code == 302
    assert queued == [str(deployment.pk)]
    assert deployment.remote_kind == "managed"
    assert deployment.scope_exclusions == ["resource-1", "resource-2"]
    assert state.remote_kind == "managed"
    assert state.desired_scope_exclusions == ["resource-1", "resource-2"]
    assert AuditLog.objects.filter(
        action="deployment.request", target_id=str(deployment.pk)
    ).exists()


def test_managed_override_view_requires_engineer(managed_rule, target, viewer_user, client):
    client.force_login(viewer_user)

    response = client.post(
        reverse("deployments:managed_override", args=[managed_rule.pk]),
        {"target_id": str(target.pk), "remote_id": REMOTE_ID, "enabled": "on"},
    )

    assert response.status_code == 403
    assert Deployment.objects.count() == 0


def test_managed_rollback_view_queues_task(
    managed_rule, target, engineer_user, client, monkeypatch
):
    connector = FakeManagedConnector(managed_state())
    patch_connector(monkeypatch, connector)
    for enabled, scope in ((True, ["resource-1"]), (False, ["resource-2"])):
        deployment = services.request_managed_override(
            rule=managed_rule,
            target=target,
            remote_id=REMOTE_ID,
            enabled=enabled,
            generate_issue=True,
            scope_exclusions=scope,
            actor=engineer_user,
        )
        deploy_rule_deployment.run(str(deployment.pk))
    queued = []
    monkeypatch.setattr(
        "panoptes.deployments.views.deploy_rule_deployment.delay",
        lambda deployment_id: queued.append(deployment_id),
    )
    client.force_login(engineer_user)

    response = client.post(
        reverse("deployments:managed_rollback", args=[managed_rule.pk]),
        {"target_id": str(target.pk)},
    )

    rollback = Deployment.objects.filter(action=DeploymentAction.ROLLBACK).get(
        rule=managed_rule, target=target
    )
    assert response.status_code == 302
    assert queued == [str(rollback.pk)]


def test_rule_detail_renders_managed_override_editor(managed_rule, target, engineer_user, client):
    state = DeploymentState.objects.create(
        rule=managed_rule,
        target=target,
        remote_kind="managed",
        remote_id=REMOTE_ID,
        status=DeploymentStatus.SYNCED,
        desired_enabled=True,
        desired_generate_issue=True,
        desired_scope_exclusions=["resource-1"],
    )
    client.force_login(engineer_user)

    response = client.get(reverse("rules:detail", args=[managed_rule.pk]))

    content = response.content.decode()
    assert response.status_code == 200
    assert "MANAGED" in content
    assert "Managed rule override" in content
    assert "Edit managed override" in content
    assert f"managed-override-{target.pk}" in content
    assert REMOTE_ID in content
    assert "resource-1" in content
    assert state.desired_scope_exclusions == ["resource-1"]


def test_rule_detail_renders_managed_binding_for_managed_platform(
    managed_rule, target, engineer_user, client
):
    client.force_login(engineer_user)

    response = client.get(reverse("rules:detail", args=[managed_rule.pk]))

    content = response.content.decode()
    assert response.status_code == 200
    assert "Bind managed override" in content
    assert f"managed-override-{target.pk}" in content
