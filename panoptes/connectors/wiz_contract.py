"""Schema contract checks for the Wiz Defend GraphQL adapter.

The contract is derived from the operations the adapter actually sends. Run the
opt-in live checks (``panoptes_verify_wiz_contract`` or the gated pytest module)
against a real Wiz tenant to confirm the assumptions documented in
``docs/wiz-defend-contract.md``.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any


def _type_ref(depth: int = 0) -> str:
    if depth >= 6:
        return "kind name"
    return f"kind name ofType {{ {_type_ref(depth + 1)} }}"


_TYPE_REF = _type_ref()
_ROOT_FIELD = "name args { name type { " + _TYPE_REF + " } } type { " + _TYPE_REF + " }"

INTROSPECTION_QUERY = f"""
query VerifyWizDefendContract {{
  __schema {{
    queryType {{ fields {{ {_ROOT_FIELD} }} }}
    mutationType {{ fields {{ {_ROOT_FIELD} }} }}
    types {{
      kind
      name
      fields {{ name type {{ {_TYPE_REF} }} }}
      inputFields {{ name type {{ {_TYPE_REF} }} }}
      enumValues {{ name }}
    }}
  }}
}}
"""

REQUIRED_QUERY_FIELDS = ("cloudEventRule", "detections")
REQUIRED_MUTATION_FIELDS = (
    "verifyCloudEventRule",
    "createCloudEventRule",
    "updateCloudEventRule",
)
RULE_INPUT_FIELDS = (
    "name",
    "description",
    "severity",
    "query",
    "tags",
    "enabled",
    "generateIssue",
)
REQUIRED_INPUT_TYPES = {
    "CloudEventRuleInput": RULE_INPUT_FIELDS,
    "CreateCloudEventRuleInput": RULE_INPUT_FIELDS,
    "UpdateCloudEventRuleInput": ("id", "scopeExclusions", *RULE_INPUT_FIELDS),
}
RULE_OUTPUT_FIELDS = (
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
)
SEVERITY_VALUES = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"})


@dataclass(frozen=True)
class ContractReport:
    issues: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return not self.issues


def _find_field(fields: Any, name: str) -> Mapping[str, Any] | None:
    if not isinstance(fields, list):
        return None
    for field in fields:
        if isinstance(field, Mapping) and field.get("name") == name:
            return field
    return None


def _named_type(type_map: Mapping[str, Mapping[str, Any]], ref: Any) -> Mapping[str, Any] | None:
    current = ref
    while isinstance(current, Mapping) and current.get("kind") in {"NON_NULL", "LIST"}:
        current = current.get("ofType")
    if not isinstance(current, Mapping):
        return None
    return type_map.get(str(current.get("name")))


def _fields_of(type_map, ref) -> list[Any]:
    type_def = _named_type(type_map, ref)
    if type_def is None:
        return []
    fields = type_def.get("fields")
    if isinstance(fields, list):
        return fields
    input_fields = type_def.get("inputFields")
    return input_fields if isinstance(input_fields, list) else []


def _check_names(issues: list[str], context: str, fields: Any, required) -> None:
    for name in required:
        if _find_field(fields, name) is None:
            issues.append(f"{context}: missing field {name}")


def _check_operation(
    issues: list[str],
    context: str,
    root_fields: Any,
    name: str,
    *,
    args: tuple[str, ...] = (),
) -> Mapping[str, Any] | None:
    field = _find_field(root_fields, name)
    if field is None:
        issues.append(f"{context}: missing operation {name}")
        return None
    _check_names(issues, f"{context}.{name} args", field.get("args"), args)
    return field


def _check_rule_outputs(
    issues: list[str],
    context: str,
    type_map: Mapping[str, Mapping[str, Any]],
    field: Mapping[str, Any],
) -> None:
    fields = _fields_of(type_map, field.get("type"))
    _check_names(issues, f"{context} result", fields, RULE_OUTPUT_FIELDS)


def verify_wiz_defend_schema(schema: Mapping[str, Any] | None) -> ContractReport:
    issues: list[str] = []
    if not isinstance(schema, Mapping):
        return ContractReport(issues=("introspection: response did not include __schema",))

    types = schema.get("types")
    if not isinstance(types, list):
        return ContractReport(issues=("introspection: __schema.types is missing",))
    type_map: dict[str, Mapping[str, Any]] = {
        str(item.get("name")): item
        for item in types
        if isinstance(item, Mapping) and item.get("name")
    }

    query_type = schema.get("queryType")
    query_fields = query_type.get("fields") if isinstance(query_type, Mapping) else None
    mutation_type = schema.get("mutationType")
    mutation_fields = mutation_type.get("fields") if isinstance(mutation_type, Mapping) else None

    for name in REQUIRED_QUERY_FIELDS:
        _check_operation(issues, "query", query_fields, name)
    for name in REQUIRED_MUTATION_FIELDS:
        _check_operation(issues, "mutation", mutation_fields, name)

    for type_name, required_fields in REQUIRED_INPUT_TYPES.items():
        type_def = type_map.get(type_name)
        if type_def is None:
            issues.append(f"input type {type_name}: missing type")
            continue
        input_fields = type_def.get("inputFields")
        _check_names(issues, f"input type {type_name}", input_fields, required_fields)
        if type_name == "CloudEventRuleInput":
            severity_field = _find_field(input_fields, "severity")
            severity_type = (
                _named_type(type_map, severity_field.get("type"))
                if severity_field is not None
                else None
            )
            if severity_type is not None and severity_type.get("kind") == "ENUM":
                values = {
                    str(item.get("name"))
                    for item in severity_type.get("enumValues") or []
                    if isinstance(item, Mapping)
                }
                missing = sorted(SEVERITY_VALUES - values)
                if missing:
                    issues.append("severity enum is missing values: " + ", ".join(missing))

    cloud_rule = _check_operation(issues, "query", query_fields, "cloudEventRule", args=("id",))
    if cloud_rule is not None:
        _check_rule_outputs(issues, "query.cloudEventRule", type_map, cloud_rule)

    verify = _check_operation(
        issues, "mutation", mutation_fields, "verifyCloudEventRule", args=("input",)
    )
    if verify is not None:
        verify_fields = _fields_of(type_map, verify.get("type"))
        _check_names(
            issues, "mutation.verifyCloudEventRule result", verify_fields, ("valid", "errors")
        )
        errors_field = _find_field(verify_fields, "errors")
        if errors_field is not None:
            error_fields = _fields_of(type_map, errors_field.get("type"))
            _check_names(
                issues,
                "mutation.verifyCloudEventRule errors",
                error_fields,
                ("message", "path"),
            )

    for operation in ("createCloudEventRule", "updateCloudEventRule"):
        mutation = _check_operation(issues, "mutation", mutation_fields, operation, args=("input",))
        if mutation is None:
            continue
        result_fields = _fields_of(type_map, mutation.get("type"))
        cloud_field = _find_field(result_fields, "cloudEventRule")
        if cloud_field is None:
            issues.append(f"mutation.{operation} result: missing field cloudEventRule")
        else:
            _check_rule_outputs(
                issues, f"mutation.{operation}.cloudEventRule", type_map, cloud_field
            )

    detections = _check_operation(
        issues,
        "query",
        query_fields,
        "detections",
        args=("first", "after", "filterBy"),
    )
    if detections is not None:
        connection_fields = _fields_of(type_map, detections.get("type"))
        _check_names(issues, "query.detections result", connection_fields, ("nodes", "pageInfo"))
        nodes_field = _find_field(connection_fields, "nodes")
        if nodes_field is not None:
            node_fields = _fields_of(type_map, nodes_field.get("type"))
            _check_names(
                issues, "query.detections.nodes", node_fields, ("id", "startedAt", "issue")
            )
            issue_field = _find_field(node_fields, "issue")
            if issue_field is not None:
                issue_fields = _fields_of(type_map, issue_field.get("type"))
                _check_names(issues, "query.detections.nodes.issue", issue_fields, ("id", "status"))
        page_info_field = _find_field(connection_fields, "pageInfo")
        if page_info_field is not None:
            page_info_fields = _fields_of(type_map, page_info_field.get("type"))
            _check_names(
                issues,
                "query.detections.pageInfo",
                page_info_fields,
                ("hasNextPage", "endCursor"),
            )

    detections_field = _find_field(query_fields, "detections")
    if detections_field is not None:
        filter_arg = _find_field(detections_field.get("args"), "filterBy")
        if filter_arg is not None:
            filter_fields = _fields_of(type_map, filter_arg.get("type"))
            _check_names(
                issues,
                "query.detections filterBy",
                filter_fields,
                ("ruleId", "startedAt"),
            )
            started_field = _find_field(filter_fields, "startedAt")
            if started_field is not None:
                started_fields = _fields_of(type_map, started_field.get("type"))
                _check_names(
                    issues,
                    "query.detections filterBy.startedAt",
                    started_fields,
                    ("after", "before"),
                )
        else:
            issues.append("query.detections args: filterBy type could not be resolved")

    return ContractReport(issues=tuple(issues))
