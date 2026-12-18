from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any, ClassVar

from panoptes.rules.metadata import (
    AnnotatedPayload,
    MetadataError,
    annotate_payload,
    parse_marker,
    strip_marker,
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


class ConnectorUnsupportedError(ConnectorError):
    """The connector does not implement the requested capability."""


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
class PayloadFitReport:
    """How vendor payload caps changed an authored rule before pushing it."""

    description_truncated: bool = False
    original_description_length: int = 0
    description_length: int = 0
    description_limit: int | None = None
    dropped_tags: tuple[str, ...] = ()
    tags_limit: int | None = None
    tags_in_description: bool = True

    @property
    def dropped_tag_count(self) -> int:
        return len(self.dropped_tags)

    @property
    def changed(self) -> bool:
        return self.description_truncated or bool(self.dropped_tags)

    def as_dict(self) -> dict[str, Any]:
        return {
            "description_truncated": self.description_truncated,
            "original_description_length": self.original_description_length,
            "description_length": self.description_length,
            "description_limit": self.description_limit,
            "dropped_tags": list(self.dropped_tags),
            "dropped_tag_count": self.dropped_tag_count,
            "tags_limit": self.tags_limit,
            "tags_in_description": self.tags_in_description,
        }


@dataclass(frozen=True)
class DeploymentResult:
    success: bool
    platform: str
    remote_id: str = ""
    status: str = ""
    message: str = ""
    raw: Mapping[str, Any] = field(default_factory=dict)
    description_truncated: bool = False
    original_description_length: int = 0
    dropped_tags: tuple[str, ...] = ()

    @property
    def dropped_tag_count(self) -> int:
        return len(self.dropped_tags)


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
    kind: str = ""
    generate_issue: bool | None = None
    scope_exclusions: tuple[str, ...] = ()

    @property
    def is_managed(self) -> bool:
        return self.kind == "managed"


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

    # Conservative Panoptes-side caps. Adapters override these with documented
    # vendor limits; ``None`` disables the corresponding check.
    max_description_length: ClassVar[int | None] = None
    max_tag_length: ClassVar[int | None] = None
    max_tags: ClassVar[int | None] = None

    # Opt-in fallback for vendors whose description cap cannot fit the metadata
    # marker: correlation metadata is then carried only by the marker tag.
    allow_tags_only_metadata: ClassVar[bool] = False

    @classmethod
    def _fit_payload_limits_for(
        cls,
        payload: AnnotatedPayload,
        *,
        allow_tags_only_metadata: bool,
        max_description_length: int | None,
        max_tag_length: int | None,
        max_tags: int | None,
    ) -> tuple[AnnotatedPayload, PayloadFitReport]:
        description = payload.description
        original_description_length = len(description)
        marker = payload.metadata.marker
        marker_tag = payload.metadata.tag
        description_limit = max_description_length
        description_truncated = False
        if description_limit is not None and len(description) > description_limit:
            description_truncated = True
            if len(marker) > description_limit:
                if not allow_tags_only_metadata or marker_tag not in payload.tags:
                    raise ConnectorMetadataError(
                        "Panoptes metadata marker exceeds the vendor description limit "
                        f"({len(marker)} > {description_limit})"
                    )
                base = strip_marker(description)
                description = base[:description_limit].rstrip() if description_limit > 0 else ""
            else:
                base = strip_marker(description)
                suffix = f"\n\n{marker}" if base else marker
                budget = max(description_limit - len(suffix), 0)
                truncated = base[:budget].rstrip()
                description = f"{truncated}\n\n{marker}" if truncated else marker

        tags = list(payload.tags)
        tag_limit = max_tag_length
        if tag_limit is not None:
            if len(marker_tag) > tag_limit:
                raise ConnectorMetadataError(
                    "Panoptes metadata tag exceeds the vendor tag limit "
                    f"({len(marker_tag)} > {tag_limit})"
                )
            too_long = [tag for tag in tags if tag != marker_tag and len(tag) > tag_limit]
            if too_long:
                raise ConnectorMetadataError(
                    "Vendor tag limit exceeded: " + ", ".join(sorted(set(too_long))[:5])
                )

        dropped_tags: list[str] = []
        tag_count = max_tags
        if tag_count is not None and len(tags) > tag_count:
            non_marker = [tag for tag in tags if tag != marker_tag]
            kept = non_marker[: max(tag_count - 1, 0)]
            dropped_tags = non_marker[len(kept) :]
            tags = [*kept, marker_tag]

        report = PayloadFitReport(
            description_truncated=description_truncated,
            original_description_length=original_description_length,
            description_length=len(description),
            description_limit=description_limit,
            dropped_tags=tuple(dropped_tags),
            tags_limit=tag_count,
            tags_in_description=marker in description,
        )
        return replace(payload, description=description, tags=tuple(tags)), report

    def _fit_payload_limits(
        self, payload: AnnotatedPayload
    ) -> tuple[AnnotatedPayload, PayloadFitReport]:
        return self._fit_payload_limits_for(
            payload,
            allow_tags_only_metadata=self.allow_tags_only_metadata,
            max_description_length=self.max_description_length,
            max_tag_length=self.max_tag_length,
            max_tags=self.max_tags,
        )

    @classmethod
    def preview_payload_fit(cls, rule_version: RuleVersion) -> PayloadFitReport:
        """Report what vendor caps would trim without making a vendor call."""
        rule = rule_version.rule
        try:
            payload = annotate_payload(
                rule_version=rule_version,
                description=rule.description,
                tags=rule.tags or (),
                include_tags=True,
            )
        except MetadataError as exc:
            raise ConnectorMetadataError(str(exc)) from exc
        _, report = cls._fit_payload_limits_for(
            payload,
            allow_tags_only_metadata=cls.allow_tags_only_metadata,
            max_description_length=cls.max_description_length,
            max_tag_length=cls.max_tag_length,
            max_tags=cls.max_tags,
        )
        return report

    def _annotate_rule_version(
        self,
        rule_version: RuleVersion,
        *,
        include_tags: bool = True,
    ) -> tuple[AnnotatedPayload, PayloadFitReport]:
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

        payload, fit_report = self._fit_payload_limits(payload)

        description_markers = payload.description.count("[panoptes_id:")
        if description_markers == 0:
            has_tag_marker = self.allow_tags_only_metadata and payload.metadata.tag in payload.tags
            if not has_tag_marker:
                raise ConnectorMetadataError(
                    "Vendor payload description must contain exactly one Panoptes marker"
                )
        elif description_markers != 1:
            raise ConnectorMetadataError(
                "Vendor payload description must contain exactly one Panoptes marker"
            )
        else:
            parsed = parse_marker(payload.description)
            if parsed != payload.metadata:
                raise ConnectorMetadataError(
                    "Vendor payload description contains an invalid Panoptes marker"
                )
        return payload, fit_report

    def annotate_rule_version(
        self,
        rule_version: RuleVersion,
        *,
        include_tags: bool = True,
    ) -> AnnotatedPayload:
        payload, _ = self._annotate_rule_version(rule_version, include_tags=include_tags)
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

    def fetch_managed_rule(self, remote_id: str) -> RemoteRuleState:
        """Fetch a managed rule and reject custom rules.

        Adapters that support managed overrides set ``supports_managed_rules``
        and report ``RemoteRuleState.kind`` as ``managed`` or ``custom``.
        """
        if not self.supports_managed_rules:
            raise ConnectorUnsupportedError(
                f"{self.platform} connector does not support managed rule overrides"
            )
        state = self.fetch_deployed_state(remote_id)
        if not state.is_managed:
            raise ConnectorResponseError(
                f"Remote rule {remote_id} is not a managed rule (kind={state.kind or 'unknown'})"
            )
        return state

    def update_managed_override(
        self,
        remote_id: str,
        *,
        enabled: bool | None = None,
        generate_issue: bool | None = None,
        scope_exclusions: Sequence[str] | None = None,
    ) -> DeploymentResult:
        """Update an override on a built-in managed rule. Call from Celery.

        Only the provided fields change. Adapters must reject custom rules.
        """
        raise ConnectorUnsupportedError(
            f"{self.platform} connector does not support managed rule overrides"
        )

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


def connector_supports_managed_rules(platform: str) -> bool:
    connector_class = _CONNECTOR_REGISTRY.get(str(platform))
    return bool(connector_class and connector_class.supports_managed_rules)


def connector_payload_fit(platform: str, rule_version: RuleVersion) -> PayloadFitReport | None:
    """Preview payload trimming for a registered connector without network access."""
    connector_class = _CONNECTOR_REGISTRY.get(str(platform))
    if connector_class is None:
        return None
    return connector_class.preview_payload_fit(rule_version)


def get_connector(platform: str, **kwargs) -> BasePlatformConnector:
    key = str(platform)
    connector_class = _CONNECTOR_REGISTRY.get(key)
    if connector_class is None:
        raise ConnectorConfigurationError(f"No connector registered for platform: {key}")
    return connector_class(**kwargs)
