import json
from datetime import UTC, datetime

import httpx
import pytest
import respx

from panoptes.connectors import (
    ConnectorAuthenticationError,
    ConnectorMetadataError,
    ConnectorRateLimitError,
    ConnectorResponseError,
    ConnectorTransientError,
    WizDefendConnector,
)
from panoptes.rules.metadata import build_metadata
from panoptes.rules.models import Platform, Severity
from panoptes.rules.services import create_rule, create_rule_version
from tests.test_connectors import connector_config

pytestmark = pytest.mark.django_db

SHA = "a" * 40
AUTH_JSON = {"access_token": "access-token", "expires_in": 3600}
RULE_NODE = {
    "id": "wiz-rule-1",
    "name": "Suspicious curl",
    "description": "",
    "enabled": True,
    "query": "process.name = 'curl'",
    "tags": ["runtime"],
}


@pytest.fixture(autouse=True)
def router():
    with respx.mock(assert_all_called=False) as router:
        yield router


@pytest.fixture
def rule_version():
    rule = create_rule(
        name="Suspicious curl",
        platform=Platform.WIZ_DEFEND,
        severity=Severity.HIGH,
        description="Detects curl execution",
        tags=["runtime"],
    )
    return create_rule_version(
        rule=rule,
        body="process.name = 'curl'",
        commit_sha=SHA,
    )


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


def mock_graphql(router, payload, *, status_code=200):
    return router.post(connector_config().api_url).mock(
        return_value=httpx.Response(status_code, json=payload)
    )


def sent_variables(route) -> dict:
    return json.loads(route.calls[0].request.content)["variables"]


def test_deploy_rule_injects_metadata(router, connector, rule_version):
    mock_auth(router)
    api = mock_graphql(
        router,
        {
            "data": {
                "createCloudEventRule": {
                    "cloudEventRule": {**RULE_NODE, "id": "wiz-rule-1"},
                }
            }
        },
    )

    result = connector.deploy_rule(rule_version)

    assert result.success is True
    assert result.remote_id == "wiz-rule-1"
    assert result.status == "created"
    variables = sent_variables(api)
    rule_input = variables["input"]
    metadata = build_metadata(rule_version)
    assert rule_input["description"].count("[panoptes_id:") == 1
    assert metadata.marker in rule_input["description"]
    assert metadata.tag in rule_input["tags"]
    assert rule_input["severity"] == "HIGH"
    assert rule_input["query"] == rule_version.body


def test_deploy_rule_updates_existing_rule(router, connector, rule_version):
    mock_auth(router)
    api = mock_graphql(
        router,
        {
            "data": {
                "updateCloudEventRule": {
                    "cloudEventRule": {**RULE_NODE, "id": "wiz-rule-1", "enabled": False}
                }
            }
        },
    )

    result = connector.deploy_rule(rule_version, remote_id="wiz-rule-1", enabled=False)

    assert result.success is True
    assert result.remote_id == "wiz-rule-1"
    assert result.status == "updated"
    rule_input = sent_variables(api)["input"]
    assert rule_input["id"] == "wiz-rule-1"
    assert rule_input["enabled"] is False
    assert rule_input["query"] == rule_version.body


def test_validate_rule_returns_vendor_messages(router, connector, rule_version):
    mock_auth(router)
    mock_graphql(
        router,
        {
            "data": {
                "verifyCloudEventRule": {
                    "valid": False,
                    "errors": [{"message": "Invalid cloud event query", "path": ["query"]}],
                }
            }
        },
    )

    result = connector.validate_rule(rule_version)

    assert result.valid is False
    assert result.error_messages == ("Invalid cloud event query",)
    assert result.errors[0].path == ("query",)


def test_validate_rule_success(router, connector, rule_version):
    mock_auth(router)
    mock_graphql(router, {"data": {"verifyCloudEventRule": {"valid": True, "errors": []}}})

    result = connector.validate_rule(rule_version)

    assert result.valid is True
    assert result.messages == ()


def test_missing_metadata_is_rejected_before_http(router, connector):
    rule = create_rule(
        name="Uncommitted Wiz rule",
        platform=Platform.WIZ_DEFEND,
        severity=Severity.MEDIUM,
    )
    version = create_rule_version(rule=rule, body="process.name = 'wget'")
    auth = mock_auth(router)

    with pytest.raises(ConnectorMetadataError):
        connector.validate_rule(version)

    assert auth.calls == []


def test_rate_limit_is_typed(router, connector, rule_version):
    mock_auth(router)
    router.post(connector_config().api_url).mock(
        return_value=httpx.Response(
            429,
            headers={"Retry-After": "12"},
            json={"errors": [{"message": "Too many requests"}]},
        )
    )

    with pytest.raises(ConnectorRateLimitError) as exc_info:
        connector.deploy_rule(rule_version)

    assert exc_info.value.retryable is True
    assert exc_info.value.retry_after == 12.0


def test_transport_failure_is_typed_as_retryable(router, connector, rule_version):
    mock_auth(router)
    router.post(connector_config().api_url).mock(
        side_effect=httpx.ConnectError("connection refused")
    )

    with pytest.raises(ConnectorTransientError) as exc_info:
        connector.deploy_rule(rule_version)

    assert exc_info.value.retryable is True


def test_expired_access_token_is_refreshed_once(router, connector):
    auth = mock_auth(router)
    api = router.post(connector_config().api_url).mock(
        side_effect=[
            httpx.Response(401, json={"errors": [{"message": "token expired"}]}),
            httpx.Response(
                200,
                json={
                    "data": {
                        "cloudEventRule": {
                            **RULE_NODE,
                            "description": "rule",
                            "sourceType": "CLOUD_EVENTS",
                            "type": "CUSTOM",
                        }
                    }
                },
            ),
        ]
    )

    state = connector.fetch_deployed_state("wiz-rule-1")

    assert state.remote_id == "wiz-rule-1"
    assert state.enabled is True
    assert auth.call_count == 2
    assert api.call_count == 2


def test_oauth_failure_is_typed(router, connector):
    router.post(connector_config().auth_url).mock(
        return_value=httpx.Response(401, json={"error": "invalid_client"})
    )

    with pytest.raises(ConnectorAuthenticationError):
        connector.fetch_deployed_state("wiz-rule-1")


def test_graphql_errors_are_typed(router, connector, rule_version):
    mock_auth(router)
    mock_graphql(
        router,
        {
            "errors": [
                {
                    "message": "Cannot query field 'query'",
                    "extensions": {"code": "GRAPHQL_VALIDATION_FAILED"},
                }
            ]
        },
    )

    with pytest.raises(ConnectorResponseError) as exc_info:
        connector.deploy_rule(rule_version)

    assert "GRAPHQL_VALIDATION_FAILED" in str(exc_info.value)


def test_set_rule_status_updates_remote(router, connector):
    mock_auth(router)
    api = mock_graphql(
        router,
        {"data": {"updateCloudEventRule": {"cloudEventRule": {**RULE_NODE, "enabled": False}}}},
    )

    result = connector.set_rule_status("wiz-rule-1", enabled=False)

    assert result.success is True
    assert result.status == "disabled"
    assert sent_variables(api)["input"] == {"id": "wiz-rule-1", "enabled": False}


def test_fetch_deployed_state_parses_marker(router, connector, rule_version):
    mock_auth(router)
    marker = build_metadata(rule_version).marker
    mock_graphql(
        router,
        {
            "data": {
                "cloudEventRule": {
                    **RULE_NODE,
                    "description": f"Detects curl execution\n\n{marker}",
                    "sourceType": "CLOUD_EVENTS",
                    "type": "CUSTOM",
                }
            }
        },
    )

    state = connector.fetch_deployed_state("wiz-rule-1")

    assert state.metadata["version"] == "0.1.0"
    assert state.metadata["commit_sha"] == SHA
    assert state.body == rule_version.body


def test_fetch_efficiency_metrics_groups_by_day(router, connector):
    mock_auth(router)
    mock_graphql(
        router,
        {
            "data": {
                "detections": {
                    "nodes": [
                        {
                            "id": "d1",
                            "startedAt": "2026-01-01T10:00:00Z",
                            "issue": {"id": "i1", "status": "RESOLVED"},
                        },
                        {
                            "id": "d2",
                            "startedAt": "2026-01-01T11:00:00Z",
                            "issue": {"id": "i2", "status": "REJECTED"},
                        },
                        {
                            "id": "d3",
                            "startedAt": "2026-01-02T09:00:00Z",
                            "issue": None,
                        },
                    ],
                    "pageInfo": {"hasNextPage": False, "endCursor": None},
                }
            }
        },
    )

    points = connector.fetch_efficiency_metrics(
        "wiz-rule-1",
        since=datetime(2026, 1, 1, tzinfo=UTC),
        until=datetime(2026, 1, 3, tzinfo=UTC),
    )

    assert len(points) == 2
    first, second = points
    assert first.triggers == 2
    assert first.true_positives == 1
    assert first.false_positives == 1
    assert second.triggers == 1
    assert second.true_positives == 0


def test_fetch_efficiency_metrics_paginates(router, connector):
    mock_auth(router)
    router.post(connector_config().api_url).mock(
        side_effect=[
            httpx.Response(
                200,
                json={
                    "data": {
                        "detections": {
                            "nodes": [
                                {
                                    "id": "d1",
                                    "startedAt": "2026-01-01T10:00:00Z",
                                    "issue": {"id": "i1", "status": "RESOLVED"},
                                }
                            ],
                            "pageInfo": {"hasNextPage": True, "endCursor": "cursor-1"},
                        }
                    }
                },
            ),
            httpx.Response(
                200,
                json={
                    "data": {
                        "detections": {
                            "nodes": [
                                {
                                    "id": "d2",
                                    "startedAt": "2026-01-01T11:00:00Z",
                                    "issue": None,
                                }
                            ],
                            "pageInfo": {"hasNextPage": False, "endCursor": None},
                        }
                    }
                },
            ),
        ]
    )

    points = connector.fetch_efficiency_metrics(
        "wiz-rule-1",
        since=datetime(2026, 1, 1, tzinfo=UTC),
        until=datetime(2026, 1, 2, tzinfo=UTC),
    )

    assert len(points) == 1
    assert points[0].triggers == 2


def test_deploy_rule_rejects_placeholder_commit_before_http(router, connector):
    rule = create_rule(
        name="Placeholder commit Wiz rule",
        platform=Platform.WIZ_DEFEND,
        severity=Severity.MEDIUM,
    )
    version = create_rule_version(rule=rule, body="process.name = 'wget'", commit_sha="0" * 40)
    auth = mock_auth(router)

    with pytest.raises(ConnectorMetadataError, match="Placeholder|placeholder|Invalid commit"):
        connector.deploy_rule(version)

    assert auth.calls == []


def test_validate_rule_rejects_placeholder_commit_before_http(router, connector):
    rule = create_rule(
        name="Placeholder commit Wiz rule validate",
        platform=Platform.WIZ_DEFEND,
        severity=Severity.MEDIUM,
    )
    version = create_rule_version(rule=rule, body="process.name = 'wget'", commit_sha="0" * 40)
    auth = mock_auth(router)

    with pytest.raises(ConnectorMetadataError):
        connector.validate_rule(version)

    assert auth.calls == []


def test_deploy_rule_replaces_stale_description_and_tag_markers(router, connector):
    rule = create_rule(
        name="Stale metadata Wiz rule",
        platform=Platform.WIZ_DEFEND,
        severity=Severity.HIGH,
        description="Detect old marker\n\n[panoptes_id:old | v0.1.0 | commit:deadbeef]",
        tags=["runtime", "panoptes:stale-tag"],
    )
    version = create_rule_version(rule=rule, body="process.name = 'curl'", commit_sha=SHA)
    mock_auth(router)
    api = mock_graphql(
        router,
        {"data": {"createCloudEventRule": {"cloudEventRule": {**RULE_NODE, "id": "wiz-rule-1"}}}},
    )

    connector.deploy_rule(version)

    rule_input = sent_variables(api)["input"]
    metadata = build_metadata(version)
    assert rule_input["description"].count("[panoptes_id:") == 1
    assert metadata.marker in rule_input["description"]
    assert "deadbeef" not in rule_input["description"]
    panoptes_tags = [tag for tag in rule_input["tags"] if tag.startswith("panoptes:")]
    assert panoptes_tags == [metadata.tag]


def test_long_description_is_truncated_before_push_but_marker_survives(
    router, connector, rule_version
):
    rule = rule_version.rule
    rule.description = "x" * 5000
    rule.save(update_fields=["description"])
    connector.max_description_length = 200
    mock_auth(router)
    api = mock_graphql(
        router,
        {"data": {"createCloudEventRule": {"cloudEventRule": {**RULE_NODE, "id": "wiz-rule-1"}}}},
    )

    connector.deploy_rule(rule_version)

    description = sent_variables(api)["input"]["description"]
    marker = build_metadata(rule_version).marker
    assert len(description) <= 200
    assert description.count("[panoptes_id:") == 1
    assert description.endswith(marker)
    assert description.startswith("x")


def test_exact_description_limit_is_not_truncated(router, connector, rule_version):
    marker = build_metadata(rule_version).marker
    limit = 200
    rule = rule_version.rule
    rule.description = "y" * (limit - len(marker) - 2)
    rule.save(update_fields=["description"])
    connector.max_description_length = limit
    mock_auth(router)
    api = mock_graphql(
        router,
        {"data": {"createCloudEventRule": {"cloudEventRule": {**RULE_NODE, "id": "wiz-rule-1"}}}},
    )

    connector.deploy_rule(rule_version)

    description = sent_variables(api)["input"]["description"]
    assert description == f"{rule.description}\n\n{marker}"
    assert len(description) == limit


def test_description_limit_smaller_than_marker_is_rejected_when_fallback_disabled(
    router, connector, rule_version
):
    connector.allow_tags_only_metadata = False
    connector.max_description_length = 10
    auth = mock_auth(router)

    with pytest.raises(ConnectorMetadataError, match="marker exceeds"):
        connector.deploy_rule(rule_version)

    assert auth.calls == []


def test_tiny_description_limit_falls_back_to_tag_marker(router, connector, rule_version):
    connector.max_description_length = 10
    mock_auth(router)
    api = mock_graphql(
        router,
        {
            "data": {
                "createCloudEventRule": {
                    "cloudEventRule": {**RULE_NODE, "id": "wiz-rule-1"},
                }
            }
        },
    )

    connector.deploy_rule(rule_version)

    rule_input = sent_variables(api)["input"]
    metadata = build_metadata(rule_version)
    assert len(rule_input["description"]) <= 10
    assert "[panoptes_id:" not in rule_input["description"]
    assert rule_input["description"] == "Detects cu"
    assert metadata.tag in rule_input["tags"]


def test_fetch_deployed_state_reads_tag_marker_fallback(router, connector, rule_version):
    metadata = build_metadata(rule_version)
    mock_auth(router)
    mock_graphql(
        router,
        {
            "data": {
                "cloudEventRule": {
                    **RULE_NODE,
                    "description": "Detects cu",
                    "tags": ["runtime", metadata.tag],
                }
            }
        },
    )

    state = connector.fetch_deployed_state("wiz-rule-1")

    assert state.metadata == {
        "rule_id": str(metadata.rule_id),
        "version": metadata.version,
        "commit_sha": metadata.commit_sha,
    }


def test_overlong_tag_is_rejected_before_http(router, connector):
    rule = create_rule(
        name="Long tag Wiz rule",
        platform=Platform.WIZ_DEFEND,
        severity=Severity.MEDIUM,
        tags=["a" * 64],
    )
    version = create_rule_version(rule=rule, body="process.name = 'curl'", commit_sha="abcdef1")
    connector.max_tag_length = 62
    auth = mock_auth(router)

    with pytest.raises(ConnectorMetadataError, match="tag limit exceeded"):
        connector.deploy_rule(version)

    assert auth.calls == []


def test_marker_tag_longer_than_limit_is_rejected_before_http(router, connector, rule_version):
    connector.max_tag_length = 10
    auth = mock_auth(router)

    with pytest.raises(ConnectorMetadataError, match="metadata tag exceeds"):
        connector.deploy_rule(rule_version)

    assert auth.calls == []


def test_excess_tags_are_trimmed_and_marker_kept(router, connector, rule_version):
    rule = rule_version.rule
    rule.tags = ["a", "b", "c", "d"]
    rule.save(update_fields=["tags"])
    connector.max_tags = 3
    mock_auth(router)
    api = mock_graphql(
        router,
        {"data": {"createCloudEventRule": {"cloudEventRule": {**RULE_NODE, "id": "wiz-rule-1"}}}},
    )

    connector.deploy_rule(rule_version)

    tags = sent_variables(api)["input"]["tags"]
    marker_tag = build_metadata(rule_version).tag
    assert len(tags) == 3
    assert tags[-1] == marker_tag
    assert "a" in tags and "b" in tags


def test_deploy_result_reports_description_truncation_and_dropped_tags(
    router, connector, rule_version
):
    rule = rule_version.rule
    rule.description = "x" * 5000
    rule.tags = ["a", "b", "c", "d"]
    rule.save(update_fields=["description", "tags"])
    connector.max_description_length = 200
    connector.max_tags = 3
    mock_auth(router)
    mock_graphql(
        router,
        {"data": {"createCloudEventRule": {"cloudEventRule": {**RULE_NODE, "id": "wiz-rule-1"}}}},
    )

    result = connector.deploy_rule(rule_version)

    assert result.description_truncated is True
    assert result.original_description_length > 200
    assert result.dropped_tags == ("c", "d")
    assert result.dropped_tag_count == 2
    assert "description truncated" in result.message
    assert "2 tag(s) dropped" in result.message
    assert result.raw["payload_fit"]["description_truncated"] is True
    assert result.raw["payload_fit"]["dropped_tags"] == ["c", "d"]


def test_deploy_result_reports_no_trimming_when_within_limits(router, connector, rule_version):
    mock_auth(router)
    mock_graphql(
        router,
        {"data": {"createCloudEventRule": {"cloudEventRule": {**RULE_NODE, "id": "wiz-rule-1"}}}},
    )

    result = connector.deploy_rule(rule_version)

    assert result.description_truncated is False
    assert result.original_description_length > 0
    assert result.dropped_tags == ()
    assert result.dropped_tag_count == 0
    assert result.message == "Wiz Defend rule created"


def test_preview_payload_fit_reports_tiny_description_fallback_without_http(rule_version):
    connector_class = WizDefendConnector
    original_limit = connector_class.max_description_length
    connector_class.max_description_length = 10
    try:
        report = connector_class.preview_payload_fit(rule_version)
    finally:
        connector_class.max_description_length = original_limit

    assert report.description_truncated is True
    assert report.description_length == 10
    assert report.description_limit == 10
    assert report.tags_in_description is False
    assert report.changed is True
