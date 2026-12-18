from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from typing import Any

import httpx
from django.conf import settings

from panoptes.connectors.base import (
    BasePlatformConnector,
    ConnectorAuthenticationError,
    ConnectorConfigurationError,
    ConnectorRateLimitError,
    ConnectorResponseError,
    ConnectorTransientError,
    DeploymentResult,
    RemoteRuleState,
    RuleMetricPoint,
    ValidationMessage,
    ValidationResult,
    register_connector,
)
from panoptes.connectors.wiz_contract import (
    INTROSPECTION_QUERY,
    ContractReport,
    verify_wiz_defend_schema,
)
from panoptes.rules.metadata import parse_marker, parse_tag
from panoptes.rules.models import Platform, RuleVersion

SEVERITY_MAP = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "info": "INFORMATIONAL",
}

VERIFY_RULE_MUTATION = """
mutation VerifyCloudEventRule($input: CloudEventRuleInput!) {
  verifyCloudEventRule(input: $input) {
    valid
    errors {
      message
      path
    }
  }
}
"""

CREATE_RULE_MUTATION = """
mutation CreateCloudEventRule($input: CreateCloudEventRuleInput!) {
  createCloudEventRule(input: $input) {
    cloudEventRule {
      id
      name
      description
      enabled
      query
      tags
    }
  }
}
"""

UPDATE_RULE_MUTATION = """
mutation UpdateCloudEventRule($input: UpdateCloudEventRuleInput!) {
  updateCloudEventRule(input: $input) {
    cloudEventRule {
      id
      name
      description
      enabled
      query
      tags
    }
  }
}
"""

FETCH_RULE_QUERY = """
query CloudEventRule($id: ID!) {
  cloudEventRule(id: $id) {
    id
    name
    description
    enabled
    query
    tags
    sourceType
    type
    generateIssue
    scopeExclusions
  }
}
"""

METRICS_QUERY = """
query RuleEfficiency($ruleId: ID!, $since: DateTime, $until: DateTime, $after: String) {
  detections(
    first: 500
    after: $after
    filterBy: {
      ruleId: $ruleId
      startedAt: { after: $since, before: $until }
    }
  ) {
    nodes {
      id
      startedAt
      issue {
        id
        status
      }
    }
    pageInfo {
      hasNextPage
      endCursor
    }
  }
}
"""

MAX_METRIC_PAGES = 100

# Assumed Wiz classification: built-in/managed content is sourced from Wiz,
# custom content is authored by the tenant. Confirm with #17.
MANAGED_SOURCE_TYPES = {"WIZ", "WIZ_DEFEND", "WIZ_SENSOR", "MANAGED"}

# Panoptes-side safety caps for Wiz Defend payloads. Wiz accepts longer values in
# practice, but keeping descriptions and tags bounded avoids tenant-specific
# rejections. Confirm against the live contract in #17 before raising these.
MAX_DESCRIPTION_LENGTH = 1024
MAX_TAG_LENGTH = 256
MAX_TAGS = 50


@dataclass(frozen=True)
class WizDefendConfig:
    auth_url: str
    api_url: str
    client_id: str
    client_secret: str
    audience: str = "wiz-api"
    timeout: float = 15.0

    @classmethod
    def from_settings(cls) -> WizDefendConfig:
        if not settings.PANOPTES_WIZ_ENABLED:
            raise ConnectorConfigurationError("Wiz connector is disabled")
        missing = [
            name
            for name, value in (
                ("PANOPTES_WIZ_CLIENT_ID", settings.PANOPTES_WIZ_CLIENT_ID),
                ("PANOPTES_WIZ_CLIENT_SECRET", settings.PANOPTES_WIZ_CLIENT_SECRET),
                ("PANOPTES_WIZ_API_URL", settings.PANOPTES_WIZ_API_URL),
                ("PANOPTES_WIZ_AUTH_URL", settings.PANOPTES_WIZ_AUTH_URL),
            )
            if not value
        ]
        if missing:
            raise ConnectorConfigurationError(
                f"Missing Wiz connector settings: {', '.join(missing)}"
            )
        return cls(
            auth_url=settings.PANOPTES_WIZ_AUTH_URL,
            api_url=settings.PANOPTES_WIZ_API_URL,
            client_id=settings.PANOPTES_WIZ_CLIENT_ID,
            client_secret=settings.PANOPTES_WIZ_CLIENT_SECRET,
            audience=settings.PANOPTES_WIZ_AUDIENCE,
            timeout=float(settings.PANOPTES_WIZ_TIMEOUT_SECONDS),
        )


def _rule_kind(node: Mapping[str, Any]) -> str:
    if node.get("isManaged") is True:
        return "managed"
    source = str(node.get("sourceType") or "").strip().upper()
    return "managed" if source in MANAGED_SOURCE_TYPES else "custom"


def _normalize_scope_exclusions(values: Any) -> tuple[str, ...]:
    if values is None:
        return ()
    if isinstance(values, (str, bytes)) or not isinstance(values, Sequence):
        raise ConnectorResponseError("Wiz scope exclusions must be a list")
    normalized: list[str] = []
    for value in values:
        if isinstance(value, Mapping):
            value = value.get("id") or value.get("name") or value.get("value")
        text = str(value or "").strip()
        if text and text not in normalized:
            normalized.append(text)
    return tuple(normalized)


@register_connector
class WizDefendConnector(BasePlatformConnector):
    platform = Platform.WIZ_DEFEND
    supports_managed_rules = True
    allow_tags_only_metadata = True
    max_description_length = MAX_DESCRIPTION_LENGTH
    max_tag_length = MAX_TAG_LENGTH
    max_tags = MAX_TAGS

    def __init__(
        self,
        *,
        config: WizDefendConfig | None = None,
        client: httpx.Client | None = None,
        now: Callable[[], datetime] | None = None,
    ):
        self.config = config or WizDefendConfig.from_settings()
        self._client = client or httpx.Client(timeout=self.config.timeout)
        self._owns_client = client is None
        self._now = now or (lambda: datetime.now(UTC))
        self._access_token: str | None = None
        self._token_expires_at: datetime | None = None

    def _current_time(self) -> datetime:
        current = self._now()
        return current if current.tzinfo else current.replace(tzinfo=UTC)

    def _token(self) -> str:
        now = self._current_time()
        if (
            self._access_token
            and self._token_expires_at
            and now < self._token_expires_at - timedelta(seconds=30)
        ):
            return self._access_token

        response = self._post(
            self.config.auth_url,
            context="Wiz OAuth token request",
            data={
                "grant_type": "client_credentials",
                "client_id": self.config.client_id,
                "client_secret": self.config.client_secret,
                "audience": self.config.audience,
            },
            headers={"Accept": "application/json"},
        )
        if response.status_code == 429:
            raise self._rate_limit_error(response, "Wiz OAuth token request")
        if response.status_code in {400, 401, 403}:
            raise ConnectorAuthenticationError(
                "Wiz OAuth token request was rejected",
                status_code=response.status_code,
                details=self._response_payload(response),
            )
        self._raise_for_status(response, "Wiz OAuth token request")

        payload = self._response_payload(response)
        token = payload.get("access_token")
        if not token:
            raise ConnectorAuthenticationError(
                "Wiz OAuth response did not include an access token",
                details=payload,
            )
        try:
            expires_in = int(payload.get("expires_in", 3600))
        except (TypeError, ValueError):
            expires_in = 3600
        self._access_token = str(token)
        self._token_expires_at = now + timedelta(seconds=max(expires_in, 0))
        return self._access_token

    def _graphql(
        self,
        query: str,
        variables: Mapping[str, Any],
        *,
        operation: str,
        retry_auth: bool = True,
    ) -> Mapping[str, Any]:
        token = self._token()
        response = self._post(
            self.config.api_url,
            context=f"Wiz GraphQL {operation}",
            json={"query": query, "variables": dict(variables)},
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
            },
        )

        if response.status_code == 401 and retry_auth:
            self._access_token = None
            self._token_expires_at = None
            return self._graphql(
                query,
                variables,
                operation=operation,
                retry_auth=False,
            )

        if response.status_code == 429:
            raise self._rate_limit_error(response, f"Wiz GraphQL {operation}")
        if response.status_code in {401, 403}:
            raise ConnectorAuthenticationError(
                f"Wiz GraphQL {operation} was not authorized",
                status_code=response.status_code,
                details=self._response_payload(response),
            )
        self._raise_for_status(response, f"Wiz GraphQL {operation}")

        payload = self._response_payload(response)
        errors = payload.get("errors") or []
        if errors:
            raise ConnectorResponseError(
                self._format_graphql_errors(operation, errors),
                details=errors,
            )
        data = payload.get("data")
        if not isinstance(data, dict):
            raise ConnectorResponseError(
                f"Wiz GraphQL {operation} returned no data object",
                details=payload,
            )
        return data

    def _post(self, url: str, *, context: str, **kwargs: Any) -> httpx.Response:
        try:
            return self._client.post(url, **kwargs)
        except httpx.RequestError as exc:
            raise ConnectorTransientError(
                f"{context} failed before receiving a response: {exc}",
                details=str(exc),
            ) from exc

    def _raise_for_status(self, response: httpx.Response, context: str) -> None:
        if response.status_code >= 500:
            raise ConnectorTransientError(
                f"{context} failed with HTTP {response.status_code}",
                status_code=response.status_code,
                details=self._response_payload(response),
            )
        if response.status_code >= 400:
            raise ConnectorResponseError(
                f"{context} failed with HTTP {response.status_code}",
                status_code=response.status_code,
                details=self._response_payload(response),
            )

    def _response_payload(self, response: httpx.Response) -> Any:
        try:
            return response.json()
        except ValueError:
            return {"body": response.text[:1000]}

    def _rate_limit_error(self, response: httpx.Response, context: str) -> ConnectorRateLimitError:
        return ConnectorRateLimitError(
            f"{context} was rate limited",
            retry_after=self._retry_after(response),
            status_code=response.status_code,
            details=self._response_payload(response),
        )

    def _retry_after(self, response: httpx.Response) -> float | None:
        value = response.headers.get("Retry-After") or response.headers.get("X-RateLimit-Reset")
        if not value:
            return None
        try:
            return float(value)
        except ValueError:
            try:
                reset_at = parsedate_to_datetime(value)
            except (TypeError, ValueError):
                return None
            if reset_at.tzinfo is None:
                reset_at = reset_at.replace(tzinfo=UTC)
            return max((reset_at - self._current_time()).total_seconds(), 0.0)

    def _format_graphql_errors(self, operation: str, errors: Sequence[Any]) -> str:
        messages = []
        for error in errors:
            if not isinstance(error, Mapping):
                messages.append(str(error))
                continue
            code = (error.get("extensions") or {}).get("code")
            message = str(error.get("message") or "Unknown GraphQL error")
            messages.append(f"{code}: {message}" if code else message)
        return f"Wiz GraphQL {operation} failed: {'; '.join(messages)}"

    def fetch_schema(self) -> Mapping[str, Any]:
        data = self._graphql(
            INTROSPECTION_QUERY,
            {},
            operation="VerifyWizDefendContract",
        )
        schema = data.get("__schema")
        return schema if isinstance(schema, Mapping) else {}

    def verify_contract(self) -> ContractReport:
        """Check the live GraphQL schema against the adapter's expected contract."""
        return verify_wiz_defend_schema(self.fetch_schema())

    def _rule_input(
        self,
        rule_version: RuleVersion,
        *,
        description: str,
        tags: Sequence[str],
        enabled: bool,
    ) -> dict[str, Any]:
        rule = rule_version.rule
        return {
            "name": rule.name,
            "description": description,
            "severity": SEVERITY_MAP.get(str(rule.severity), str(rule.severity).upper()),
            "query": rule_version.body,
            "tags": list(tags),
            "enabled": enabled,
            "generateIssue": True,
        }

    def _validation_messages(self, raw_errors: Any) -> tuple[ValidationMessage, ...]:
        messages = []
        for error in raw_errors or []:
            if isinstance(error, Mapping):
                path = error.get("path") or ()
                messages.append(
                    ValidationMessage(
                        message=str(error.get("message") or "Invalid rule"),
                        path=tuple(str(part) for part in path),
                    )
                )
            else:
                messages.append(ValidationMessage(message=str(error)))
        return tuple(messages)

    def _node(self, payload: Mapping[str, Any], field: str) -> Mapping[str, Any]:
        value = payload.get(field)
        if not isinstance(value, Mapping):
            raise ConnectorResponseError(
                f"Wiz response did not include {field}",
                details=payload,
            )
        return value

    def validate_rule(self, rule_version: RuleVersion) -> ValidationResult:
        payload = self.annotate_rule_version(rule_version)
        variables = {
            "input": self._rule_input(
                rule_version,
                description=payload.description,
                tags=payload.tags,
                enabled=True,
            )
        }
        data = self._graphql(
            VERIFY_RULE_MUTATION,
            variables,
            operation="verifyCloudEventRule",
        )
        result = self._node(data, "verifyCloudEventRule")
        messages = self._validation_messages(result.get("errors"))
        valid = bool(result.get("valid", not messages))
        if not valid and not messages:
            messages = (ValidationMessage(message="Wiz rejected the rule"),)
        return ValidationResult(
            valid=valid,
            platform=str(self.platform),
            messages=messages,
            raw=result,
        )

    def deploy_rule(
        self,
        rule_version: RuleVersion,
        *,
        remote_id: str | None = None,
        enabled: bool = True,
        target: str = "production",
    ) -> DeploymentResult:
        payload, fit_report = self._annotate_rule_version(rule_version)
        rule_input = self._rule_input(
            rule_version,
            description=payload.description,
            tags=payload.tags,
            enabled=enabled,
        )
        if remote_id:
            variables = {"input": {**rule_input, "id": remote_id}}
            data = self._graphql(
                UPDATE_RULE_MUTATION,
                variables,
                operation="updateCloudEventRule",
            )
            result = self._node(data, "updateCloudEventRule")
            status = "updated"
        else:
            data = self._graphql(
                CREATE_RULE_MUTATION,
                {"input": rule_input},
                operation="createCloudEventRule",
            )
            result = self._node(data, "createCloudEventRule")
            status = "created"

        node = self._node(result, "cloudEventRule")
        deployed_id = str(node.get("id") or remote_id or "")
        if not deployed_id:
            raise ConnectorResponseError(
                "Wiz did not return a deployed rule id",
                details=result,
            )
        message = f"Wiz Defend rule {status}"
        if fit_report.changed:
            notices = []
            if fit_report.description_truncated:
                notices.append(
                    "description truncated from "
                    f"{fit_report.original_description_length} to "
                    f"{fit_report.description_length} characters"
                )
            if fit_report.dropped_tag_count:
                notices.append(f"{fit_report.dropped_tag_count} tag(s) dropped")
            message = f"{message} ({'; '.join(notices)})"
        return DeploymentResult(
            success=True,
            platform=str(self.platform),
            remote_id=deployed_id,
            status=status,
            message=message,
            raw={"target": target, "rule": node, "payload_fit": fit_report.as_dict()},
            description_truncated=fit_report.description_truncated,
            original_description_length=fit_report.original_description_length,
            dropped_tags=fit_report.dropped_tags,
        )

    def set_rule_status(
        self,
        remote_id: str,
        *,
        enabled: bool,
    ) -> DeploymentResult:
        data = self._graphql(
            UPDATE_RULE_MUTATION,
            {"input": {"id": remote_id, "enabled": enabled}},
            operation="updateCloudEventRule",
        )
        result = self._node(data, "updateCloudEventRule")
        node = self._node(result, "cloudEventRule")
        state = "enabled" if enabled else "disabled"
        return DeploymentResult(
            success=True,
            platform=str(self.platform),
            remote_id=str(node.get("id") or remote_id),
            status=state,
            message=f"Wiz Defend rule {state}",
            raw=node,
        )

    def update_managed_override(
        self,
        remote_id: str,
        *,
        enabled: bool | None = None,
        generate_issue: bool | None = None,
        scope_exclusions: Sequence[str] | None = None,
    ) -> DeploymentResult:
        if enabled is None and generate_issue is None and scope_exclusions is None:
            raise ValueError("At least one managed override field must be provided")
        self.fetch_managed_rule(remote_id)

        rule_input: dict[str, Any] = {"id": remote_id}
        if enabled is not None:
            rule_input["enabled"] = enabled
        if generate_issue is not None:
            rule_input["generateIssue"] = generate_issue
        if scope_exclusions is not None:
            rule_input["scopeExclusions"] = list(_normalize_scope_exclusions(scope_exclusions))

        data = self._graphql(
            UPDATE_RULE_MUTATION,
            {"input": rule_input},
            operation="updateCloudEventRule",
        )
        result = self._node(data, "updateCloudEventRule")
        node = self._node(result, "cloudEventRule")
        return DeploymentResult(
            success=True,
            platform=str(self.platform),
            remote_id=str(node.get("id") or remote_id),
            status="updated",
            message="Wiz Defend managed rule override updated",
            raw={"rule": node, "override": rule_input},
        )

    def fetch_deployed_state(self, remote_id: str) -> RemoteRuleState:
        data = self._graphql(
            FETCH_RULE_QUERY,
            {"id": remote_id},
            operation="cloudEventRule",
        )
        node = self._node(data, "cloudEventRule")
        description = str(node.get("description") or "")
        tags = tuple(str(tag) for tag in (node.get("tags") or ()))
        marker = parse_marker(description)
        if marker is None:
            for tag in tags:
                marker = parse_tag(tag)
                if marker is not None:
                    break
        metadata = {}
        if marker is not None:
            metadata = {
                "rule_id": str(marker.rule_id),
                "version": marker.version,
                "commit_sha": marker.commit_sha,
            }
        generate_issue = node.get("generateIssue")
        return RemoteRuleState(
            remote_id=str(node.get("id") or remote_id),
            platform=str(self.platform),
            name=str(node.get("name") or ""),
            enabled=bool(node.get("enabled")),
            status="enabled" if node.get("enabled") else "disabled",
            description=description,
            body=str(node.get("query") or ""),
            tags=tags,
            metadata=metadata,
            raw=node,
            kind=_rule_kind(node),
            generate_issue=(bool(generate_issue) if generate_issue is not None else None),
            scope_exclusions=_normalize_scope_exclusions(node.get("scopeExclusions")),
        )

    def _metric_nodes(
        self,
        remote_id: str,
        *,
        since: datetime,
        until: datetime,
    ) -> list[Mapping[str, Any]]:
        if since.tzinfo is None:
            since = since.replace(tzinfo=UTC)
        if until.tzinfo is None:
            until = until.replace(tzinfo=UTC)
        if since > until:
            raise ValueError("since must be earlier than or equal to until")

        nodes: list[Mapping[str, Any]] = []
        after = None
        for _ in range(MAX_METRIC_PAGES):
            data = self._graphql(
                METRICS_QUERY,
                {
                    "ruleId": remote_id,
                    "since": _isoformat(since),
                    "until": _isoformat(until),
                    "after": after,
                },
                operation="detections",
            )
            connection = self._node(data, "detections")
            batch = connection.get("nodes") or []
            nodes.extend(node for node in batch if isinstance(node, Mapping))
            page_info = connection.get("pageInfo") or {}
            if not page_info.get("hasNextPage"):
                return nodes
            after = page_info.get("endCursor")
            if not after:
                return nodes
        raise ConnectorResponseError(f"Wiz detections pagination exceeded {MAX_METRIC_PAGES} pages")

    def fetch_efficiency_metrics(
        self,
        remote_id: str,
        *,
        since: datetime,
        until: datetime,
    ) -> tuple[RuleMetricPoint, ...]:
        buckets: dict[datetime, dict[str, Any]] = defaultdict(
            lambda: {
                "triggers": 0,
                "resolved": 0,
                "rejected": 0,
                "detections": [],
            }
        )
        for node in self._metric_nodes(remote_id, since=since, until=until):
            started_at = _parse_timestamp(node.get("startedAt")) or since
            bucket_time = started_at.astimezone(UTC).replace(
                hour=0,
                minute=0,
                second=0,
                microsecond=0,
            )
            bucket = buckets[bucket_time]
            bucket["triggers"] += 1
            bucket["detections"].append(node.get("id"))
            issue = node.get("issue") or {}
            status = str(issue.get("status") or "").upper()
            if status == "RESOLVED":
                bucket["resolved"] += 1
            elif status == "REJECTED":
                bucket["rejected"] += 1

        return tuple(
            RuleMetricPoint(
                timestamp=timestamp,
                triggers=bucket["triggers"],
                true_positives=bucket["resolved"],
                false_positives=bucket["rejected"],
                resolved=bucket["resolved"],
                rejected=bucket["rejected"],
                raw={"detection_ids": bucket["detections"]},
            )
            for timestamp, bucket in sorted(buckets.items())
        )

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> WizDefendConnector:
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()


def _isoformat(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _parse_timestamp(value: Any) -> datetime | None:
    if not value:
        return None
    text = str(value).replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
