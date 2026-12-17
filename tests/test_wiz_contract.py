from copy import deepcopy
from io import StringIO

import httpx
import pytest
import respx
from django.core.management import call_command
from django.core.management.base import CommandError

from panoptes.connectors import (
    WizDefendConnector,
    verify_wiz_defend_schema,
)
from tests.test_connectors import connector_config

AUTH_JSON = {"access_token": "access-token", "expires_in": 3600}


def _ref(name, kind="OBJECT"):
    return {"kind": kind, "name": name}


def _fields(*names):
    return [{"name": name, "type": _ref("String", "SCALAR")} for name in names]


def _field(name, type_name, type_kind="OBJECT", args=()):
    return {
        "name": name,
        "type": _ref(type_name, type_kind),
        "args": [{"name": arg, "type": _ref("String", "SCALAR")} for arg in args],
    }


def valid_schema():
    inputs = {}
    for type_name in (
        "CloudEventRuleInput",
        "CreateCloudEventRuleInput",
        "UpdateCloudEventRuleInput",
    ):
        names = ["name", "description", "severity", "query", "tags", "enabled", "generateIssue"]
        if type_name == "UpdateCloudEventRuleInput":
            names = ["id", "scopeExclusions", *names]
        input_fields = []
        for name in names:
            if name == "severity":
                input_fields.append({"name": name, "type": _ref("RuleSeverity", "ENUM")})
            else:
                input_fields.append({"name": name, "type": _ref("String", "SCALAR")})
        inputs[type_name] = {
            "kind": "INPUT_OBJECT",
            "name": type_name,
            "inputFields": input_fields,
        }

    types = [
        *inputs.values(),
        {
            "kind": "ENUM",
            "name": "RuleSeverity",
            "enumValues": [
                {"name": value} for value in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL")
            ],
        },
        {
            "kind": "OBJECT",
            "name": "CloudEventRule",
            "fields": _fields(
                "id",
                "name",
                "description",
                "enabled",
                "query",
                "tags",
                "sourceType",
                "type",
                "generateIssue",
                "scopeExclusions",
            ),
        },
        {
            "kind": "OBJECT",
            "name": "VerifyCloudEventRulePayload",
            "fields": [
                {"name": "valid", "type": _ref("Boolean", "SCALAR")},
                {"name": "errors", "type": _ref("RuleError")},
            ],
        },
        {
            "kind": "OBJECT",
            "name": "RuleError",
            "fields": _fields("message", "path"),
        },
        {
            "kind": "OBJECT",
            "name": "CreateCloudEventRulePayload",
            "fields": [{"name": "cloudEventRule", "type": _ref("CloudEventRule")}],
        },
        {
            "kind": "OBJECT",
            "name": "UpdateCloudEventRulePayload",
            "fields": [{"name": "cloudEventRule", "type": _ref("CloudEventRule")}],
        },
        {
            "kind": "OBJECT",
            "name": "DetectionConnection",
            "fields": [
                {"name": "nodes", "type": _ref("Detection")},
                {"name": "pageInfo", "type": _ref("PageInfo")},
            ],
        },
        {
            "kind": "OBJECT",
            "name": "Detection",
            "fields": [
                {"name": "id", "type": _ref("ID", "SCALAR")},
                {"name": "startedAt", "type": _ref("DateTime", "SCALAR")},
                {"name": "issue", "type": _ref("Issue")},
            ],
        },
        {
            "kind": "OBJECT",
            "name": "Issue",
            "fields": _fields("id", "status"),
        },
        {
            "kind": "OBJECT",
            "name": "PageInfo",
            "fields": _fields("hasNextPage", "endCursor"),
        },
        {
            "kind": "INPUT_OBJECT",
            "name": "DetectionsFilterInput",
            "inputFields": [
                {"name": "ruleId", "type": _ref("String", "SCALAR")},
                {
                    "name": "startedAt",
                    "type": _ref("StartedAtInput", "INPUT_OBJECT"),
                },
            ],
        },
        {
            "kind": "INPUT_OBJECT",
            "name": "StartedAtInput",
            "inputFields": _fields("after", "before"),
        },
    ]

    return {
        "queryType": {
            "fields": [
                {
                    "name": "cloudEventRule",
                    "type": _ref("CloudEventRule"),
                    "args": [{"name": "id", "type": _ref("ID", "SCALAR")}],
                },
                {
                    "name": "detections",
                    "type": _ref("DetectionConnection"),
                    "args": [
                        {"name": "first", "type": _ref("Int", "SCALAR")},
                        {"name": "after", "type": _ref("String", "SCALAR")},
                        {
                            "name": "filterBy",
                            "type": _ref("DetectionsFilterInput", "INPUT_OBJECT"),
                        },
                    ],
                },
            ]
        },
        "mutationType": {
            "fields": [
                _field(
                    "verifyCloudEventRule",
                    "VerifyCloudEventRulePayload",
                    args=("input",),
                ),
                _field(
                    "createCloudEventRule",
                    "CreateCloudEventRulePayload",
                    args=("input",),
                ),
                _field(
                    "updateCloudEventRule",
                    "UpdateCloudEventRulePayload",
                    args=("input",),
                ),
            ]
        },
        "types": types,
    }


def test_valid_schema_passes_contract():
    report = verify_wiz_defend_schema(valid_schema())

    assert report.ok
    assert report.issues == ()


def test_missing_schema_is_reported():
    report = verify_wiz_defend_schema(None)

    assert not report.ok
    assert "introspection" in report.issues[0]


def test_missing_operation_is_reported():
    schema = deepcopy(valid_schema())
    schema["queryType"]["fields"] = [
        field for field in schema["queryType"]["fields"] if field["name"] != "detections"
    ]

    report = verify_wiz_defend_schema(schema)

    assert "query: missing operation detections" in report.issues


def test_missing_input_field_is_reported():
    schema = deepcopy(valid_schema())
    for type_def in schema["types"]:
        if type_def["name"] == "UpdateCloudEventRuleInput":
            type_def["inputFields"] = [
                field for field in type_def["inputFields"] if field["name"] != "id"
            ]

    report = verify_wiz_defend_schema(schema)

    assert "input type UpdateCloudEventRuleInput: missing field id" in report.issues


def test_missing_severity_enum_value_is_reported():
    schema = deepcopy(valid_schema())
    for type_def in schema["types"]:
        if type_def["name"] == "RuleSeverity":
            type_def["enumValues"] = [
                value for value in type_def["enumValues"] if value["name"] != "INFORMATIONAL"
            ]

    report = verify_wiz_defend_schema(schema)

    assert "severity enum is missing values: INFORMATIONAL" in report.issues


def test_missing_nested_detection_field_is_reported():
    schema = deepcopy(valid_schema())
    for type_def in schema["types"]:
        if type_def["name"] == "Detection":
            type_def["fields"] = [
                field for field in type_def["fields"] if field["name"] != "startedAt"
            ]

    report = verify_wiz_defend_schema(schema)

    assert "query.detections.nodes: missing field startedAt" in report.issues


def _mock_wiz(router, schema):
    router.post(connector_config().auth_url).mock(return_value=httpx.Response(200, json=AUTH_JSON))
    return router.post(connector_config().api_url).mock(
        return_value=httpx.Response(200, json={"data": {"__schema": schema}})
    )


def test_connector_verify_contract_uses_introspection():
    schema = valid_schema()
    with respx.mock(assert_all_called=False) as router:
        api = _mock_wiz(router, schema)
        connector = WizDefendConnector(config=connector_config(), client=httpx.Client())
        try:
            report = connector.verify_contract()
        finally:
            connector.close()

    assert report.ok
    payload = api.calls[0].request.content.decode()
    assert "VerifyWizDefendContract" in payload
    assert "__schema" in payload


@pytest.mark.django_db
def test_verify_contract_command_success(settings):
    settings.PANOPTES_WIZ_ENABLED = True
    settings.PANOPTES_WIZ_CLIENT_ID = "client-id"
    settings.PANOPTES_WIZ_CLIENT_SECRET = "client-secret"
    settings.PANOPTES_WIZ_API_URL = connector_config().api_url
    settings.PANOPTES_WIZ_AUTH_URL = connector_config().auth_url
    settings.PANOPTES_WIZ_AUDIENCE = "wiz-api"
    stdout = StringIO()
    with respx.mock(assert_all_called=False) as router:
        _mock_wiz(router, valid_schema())
        call_command("panoptes_verify_wiz_contract", stdout=stdout)

    assert "contract verified" in stdout.getvalue()


@pytest.mark.django_db
def test_verify_contract_command_fails_on_mismatch(settings):
    settings.PANOPTES_WIZ_ENABLED = True
    settings.PANOPTES_WIZ_CLIENT_ID = "client-id"
    settings.PANOPTES_WIZ_CLIENT_SECRET = "client-secret"
    settings.PANOPTES_WIZ_API_URL = connector_config().api_url
    settings.PANOPTES_WIZ_AUTH_URL = connector_config().auth_url
    settings.PANOPTES_WIZ_AUDIENCE = "wiz-api"
    schema = deepcopy(valid_schema())
    schema["queryType"]["fields"] = []
    stderr = StringIO()
    with respx.mock(assert_all_called=False) as router:
        _mock_wiz(router, schema)
        with pytest.raises(CommandError, match="contract check failed"):
            call_command("panoptes_verify_wiz_contract", stderr=stderr)

    assert "missing operation cloudEventRule" in stderr.getvalue()
