import json

import httpx
import pytest
import respx

from panoptes.connectors import (
    BasePlatformConnector,
    ConnectorResponseError,
    ConnectorUnsupportedError,
    DeploymentResult,
    RemoteRuleState,
    ValidationResult,
    WizDefendConnector,
)
from panoptes.deployments.drift import compare_managed_override
from tests.test_connectors import connector_config

AUTH_JSON = {"access_token": "access-token", "expires_in": 3600}
MANAGED_NODE = {
    "id": "managed-rule-1",
    "name": "Built-in Wiz rule",
    "description": "Managed by Wiz",
    "enabled": True,
    "query": "",
    "tags": [],
    "sourceType": "WIZ_SENSOR",
    "type": "WORKLOAD_RUNTIME_RULE",
    "generateIssue": True,
    "scopeExclusions": ["resource-1"],
}


@pytest.fixture(autouse=True)
def router():
    with respx.mock(assert_all_called=False) as router:
        yield router


@pytest.fixture
def connector():
    client = httpx.Client()
    instance = WizDefendConnector(config=connector_config(), client=client)
    yield instance
    instance.close()


def mock_auth(router):
    return router.post(connector_config().auth_url).mock(
        return_value=httpx.Response(200, json=AUTH_JSON)
    )


def mock_rule(router, node, *, status_code=200):
    return router.post(connector_config().api_url).mock(
        return_value=httpx.Response(status_code, json={"data": {"cloudEventRule": node}})
    )


def mock_update(router, node):
    return router.post(connector_config().api_url).mock(
        return_value=httpx.Response(
            200,
            json={"data": {"updateCloudEventRule": {"cloudEventRule": node}}},
        )
    )


def sent_inputs(route):
    inputs = []
    for call in route.calls:
        variables = json.loads(call.request.content).get("variables") or {}
        if "input" in variables:
            inputs.append(variables["input"])
    return inputs


def test_fetch_deployed_state_reports_managed_override(router, connector):
    mock_auth(router)
    mock_rule(router, MANAGED_NODE)

    state = connector.fetch_deployed_state("managed-rule-1")

    assert state.kind == "managed"
    assert state.is_managed is True
    assert state.generate_issue is True
    assert state.scope_exclusions == ("resource-1",)


def test_fetch_deployed_state_reports_custom_rule(router, connector):
    mock_auth(router)
    mock_rule(router, {**MANAGED_NODE, "sourceType": "CUSTOM"})

    state = connector.fetch_deployed_state("managed-rule-1")

    assert state.kind == "custom"
    assert state.is_managed is False


def test_fetch_managed_rule_rejects_custom_rule(router, connector):
    mock_auth(router)
    mock_rule(router, {**MANAGED_NODE, "sourceType": "CUSTOM"})

    with pytest.raises(ConnectorResponseError, match="not a managed rule"):
        connector.fetch_managed_rule("managed-rule-1")


def test_update_managed_override_sends_only_provided_fields(router, connector):
    mock_auth(router)
    api = router.post(connector_config().api_url).mock(
        side_effect=[
            httpx.Response(200, json={"data": {"cloudEventRule": MANAGED_NODE}}),
            httpx.Response(
                200,
                json={
                    "data": {
                        "updateCloudEventRule": {
                            "cloudEventRule": {**MANAGED_NODE, "enabled": False}
                        }
                    }
                },
            ),
        ]
    )

    result = connector.update_managed_override("managed-rule-1", enabled=False)

    assert result.success is True
    assert result.status == "updated"
    assert result.remote_id == "managed-rule-1"
    assert sent_inputs(api) == [{"id": "managed-rule-1", "enabled": False}]


def test_update_managed_override_sends_issue_and_scope_exclusions(router, connector):
    mock_auth(router)
    api = router.post(connector_config().api_url).mock(
        side_effect=[
            httpx.Response(200, json={"data": {"cloudEventRule": MANAGED_NODE}}),
            httpx.Response(
                200,
                json={"data": {"updateCloudEventRule": {"cloudEventRule": MANAGED_NODE}}},
            ),
        ]
    )

    connector.update_managed_override(
        "managed-rule-1",
        generate_issue=False,
        scope_exclusions=["resource-2", "resource-1", "resource-2"],
    )

    assert sent_inputs(api) == [
        {
            "id": "managed-rule-1",
            "generateIssue": False,
            "scopeExclusions": ["resource-2", "resource-1"],
        }
    ]


def test_update_managed_override_rejects_custom_rule(router, connector):
    mock_auth(router)
    api = mock_rule(router, {**MANAGED_NODE, "sourceType": "CUSTOM"})

    with pytest.raises(ConnectorResponseError, match="not a managed rule"):
        connector.update_managed_override("managed-rule-1", enabled=False)

    assert len(api.calls) == 1


def test_update_managed_override_requires_a_field(connector):
    with pytest.raises(ValueError, match="At least one"):
        connector.update_managed_override("managed-rule-1")


class UnsupportedConnector(BasePlatformConnector):
    platform = "test"

    def validate_rule(self, rule_version):
        return ValidationResult(valid=True, platform=self.platform)

    def deploy_rule(self, rule_version, **kwargs):
        return DeploymentResult(success=True, platform=self.platform)

    def set_rule_status(self, remote_id, *, enabled):
        return DeploymentResult(success=True, platform=self.platform)

    def fetch_deployed_state(self, remote_id):
        return RemoteRuleState(remote_id=remote_id, platform=self.platform)

    def fetch_efficiency_metrics(self, remote_id, *, since, until):
        return ()


def test_unsupported_connector_rejects_managed_overrides():
    connector = UnsupportedConnector()

    with pytest.raises(ConnectorUnsupportedError):
        connector.fetch_managed_rule("rule-1")
    with pytest.raises(ConnectorUnsupportedError):
        connector.update_managed_override("rule-1", enabled=False)


def _managed_state(**overrides):
    values = {
        "remote_id": "managed-rule-1",
        "platform": "wiz_defend",
        "enabled": True,
        "kind": "managed",
        "generate_issue": True,
        "scope_exclusions": ("resource-1",),
    }
    values.update(overrides)
    return RemoteRuleState(**values)


def test_compare_managed_override_matches_requested_fields():
    report = compare_managed_override(
        _managed_state(),
        enabled=True,
        generate_issue=True,
        scope_exclusions=["resource-1", "resource-1"],
    )

    assert report.detected is False
    assert report.differences == ()


def test_compare_managed_override_reports_each_difference():
    report = compare_managed_override(
        _managed_state(
            enabled=False,
            generate_issue=False,
            scope_exclusions=("resource-2",),
        ),
        enabled=True,
        generate_issue=True,
        scope_exclusions=["resource-1"],
    )

    assert report.detected is True
    assert {difference.field for difference in report.differences} == {
        "enabled",
        "generate_issue",
        "scope_exclusions",
    }


def test_compare_managed_override_ignores_unspecified_fields():
    report = compare_managed_override(_managed_state(enabled=False), generate_issue=True)

    assert report.detected is False


def test_compare_managed_override_reports_custom_kind():
    report = compare_managed_override(_managed_state(kind="custom"), enabled=True)

    assert report.detected is True
    assert report.differences[0].field == "kind"
    assert report.differences[0].actual == "custom"


def test_remote_rule_state_dict_includes_managed_fields():
    from dataclasses import asdict

    payload = asdict(_managed_state())

    assert payload["kind"] == "managed"
    assert payload["generate_issue"] is True
    assert payload["scope_exclusions"] == ("resource-1",)
