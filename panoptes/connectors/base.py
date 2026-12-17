from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, ClassVar

from panoptes.rules.metadata import (
    AnnotatedPayload,
    MetadataError,
    annotate_payload,
    parse_marker,
)
from panoptes.rules.models import RuleVersion


class ConnectorError(Exception):
    def __init__(
        self,
        message: str,
        *,
        retryable: bool = False,
        status_code: int | None = None,
        details: Any = None,
    ):
        super().__init__(message)
        self.retryable = retryable
        self.status_code = status_code
        self.details = details


class ConnectorConfigurationError(ConnectorError):
    pass


class ConnectorAuthenticationError(ConnectorError):
    pass


class ConnectorMetadataError(ConnectorError):
    pass


class ConnectorResponseError(ConnectorError):
    pass


class ConnectorTransientError(ConnectorError):
    def __init__(self, message: str, **kwargs):
        kwargs.setdefault("retryable", True)
        super().__init__(message, **kwargs)


class ConnectorRateLimitError(ConnectorError):
    def __init__(
        self,
        message: str,
        *,
        retry_after: float | None = None,
        status_code: int | None = None,
        details: Any = None,
    ):
        super().__init__(
            message,
            retryable=True,
            status_code=status_code,
            details=details,
        )
        self.retry_after = retry_after


@dataclass(frozen=True)
class ValidationMessage:
    message: str
    level: str = "error"
    line: int | None = None
    path: tuple[str, ...] = ()


@dataclass(frozen=True)
class ValidationResult:
    valid: bool
    platform: str
    messages: tuple[ValidationMessage, ...] = ()
    raw: Mapping[str, Any] = field(default_factory=dict)

    @property
    def errors(self) -> tuple[ValidationMessage, ...]:
        return tuple(message for message in self.messages if message.level == "error")

    @property
    def error_messages(self) -> tuple[str, ...]:
        return tuple(message.message for message in self.errors)


@dataclass(frozen=True)
class DeploymentResult:
    success: bool
    platform: str
    remote_id: str = ""
    status: str = ""
    message: str = ""
    raw: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class RemoteRuleState:
    remote_id: str
    platform: str
    name: str = ""
    enabled: bool = False
    status: str = ""
    description: str = ""
    body: str = ""
    tags: tuple[str, ...] = ()
    metadata: Mapping[str, Any] = field(default_factory=dict)
    raw: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class RuleMetricPoint:
    timestamp: datetime
    triggers: int = 0
    true_positives: int = 0
    false_positives: int = 0
    resolved: int = 0
    rejected: int = 0
    raw: Mapping[str, Any] = field(default_factory=dict)


class BasePlatformConnector(ABC):
    platform: ClassVar[str] = ""
    supports_managed_rules: ClassVar[bool] = False

    def annotate_rule_version(
        self,
        rule_version: RuleVersion,
        *,
        include_tags: bool = True,
    ) -> AnnotatedPayload:
        rule = rule_version.rule
        try:
            payload = annotate_payload(
                rule_version=rule_version,
                description=rule.description,
                tags=rule.tags or (),
                include_tags=include_tags,
            )
        except MetadataError as exc:
            raise ConnectorMetadataError(str(exc)) from exc

        if payload.description.count("[panoptes_id:") != 1:
            raise ConnectorMetadataError(
                "Vendor payload description must contain exactly one Panoptes marker"
            )
        parsed = parse_marker(payload.description)
        if parsed != payload.metadata:
            raise ConnectorMetadataError(
                "Vendor payload description contains an invalid Panoptes marker"
            )
        return payload

    @abstractmethod
    def validate_rule(self, rule_version: RuleVersion) -> ValidationResult:
        """Fast syntax/dry-run validation. This is the only allowed request-path vendor call."""

    @abstractmethod
    def deploy_rule(
        self,
        rule_version: RuleVersion,
        *,
        remote_id: str | None = None,
        enabled: bool = True,
        target: str = "production",
    ) -> DeploymentResult:
        """Create or update a remote rule. Call from Celery, never a request/response cycle."""

    @abstractmethod
    def set_rule_status(
        self,
        remote_id: str,
        *,
        enabled: bool,
    ) -> DeploymentResult:
        """Enable or disable a remote rule. Call from Celery."""

    @abstractmethod
    def fetch_deployed_state(self, remote_id: str) -> RemoteRuleState:
        """Fetch the remote rule for drift comparison. Call from Celery."""

    @abstractmethod
    def fetch_efficiency_metrics(
        self,
        remote_id: str,
        *,
        since: datetime,
        until: datetime,
    ) -> Sequence[RuleMetricPoint]:
        """Fetch rule telemetry for a time window. Call from Celery."""

    def close(self) -> None:
        """Release connector-owned resources."""
        return None


_CONNECTOR_REGISTRY: dict[str, type[BasePlatformConnector]] = {}


def register_connector(connector_class: type[BasePlatformConnector]):
    platform = str(connector_class.platform)
    if not platform:
        raise ValueError("Connector classes must define a platform")
    _CONNECTOR_REGISTRY[platform] = connector_class
    return connector_class


def available_connectors() -> tuple[str, ...]:
    return tuple(sorted(_CONNECTOR_REGISTRY))


def get_connector(platform: str, **kwargs) -> BasePlatformConnector:
    key = str(platform)
    connector_class = _CONNECTOR_REGISTRY.get(key)
    if connector_class is None:
        raise ConnectorConfigurationError(f"No connector registered for platform: {key}")
    return connector_class(**kwargs)
