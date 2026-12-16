from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from panoptes.connectors.base import RemoteRuleState
from panoptes.rules.metadata import annotate_payload, strip_marker
from panoptes.rules.models import RuleVersion


@dataclass(frozen=True)
class DriftDifference:
    field: str
    expected: Any
    actual: Any


@dataclass(frozen=True)
class DriftReport:
    detected: bool
    differences: tuple[DriftDifference, ...] = ()

    def as_dict(self, *, checked_at: str | None = None) -> dict[str, Any]:
        payload = {
            "detected": self.detected,
            "differences": [asdict(difference) for difference in self.differences],
        }
        if checked_at:
            payload["checked_at"] = checked_at
        return payload


def compare_remote_state(
    rule_version: RuleVersion,
    remote_state: RemoteRuleState,
    *,
    expected_enabled: bool = True,
) -> DriftReport:
    rule = rule_version.rule
    payload = annotate_payload(
        rule_version=rule_version,
        description=rule.description,
        tags=rule.tags or (),
        include_tags=True,
    )

    differences: list[DriftDifference] = []
    if remote_state.name != rule.name:
        differences.append(
            DriftDifference(field="name", expected=rule.name, actual=remote_state.name)
        )
    if remote_state.body != rule_version.body:
        differences.append(
            DriftDifference(field="query", expected=rule_version.body, actual=remote_state.body)
        )

    actual_description = strip_marker(remote_state.description)
    expected_description = rule.description.strip()
    if payload.metadata.marker not in remote_state.description:
        differences.append(
            DriftDifference(
                field="metadata",
                expected=payload.metadata.marker,
                actual="missing Panoptes marker",
            )
        )
    elif actual_description != expected_description:
        differences.append(
            DriftDifference(
                field="description",
                expected=expected_description,
                actual=actual_description,
            )
        )

    missing_tags = [tag for tag in payload.tags if tag not in remote_state.tags]
    if missing_tags:
        differences.append(
            DriftDifference(
                field="tags",
                expected=", ".join(missing_tags),
                actual=", ".join(remote_state.tags),
            )
        )

    if remote_state.enabled != expected_enabled:
        differences.append(
            DriftDifference(
                field="enabled",
                expected=expected_enabled,
                actual=remote_state.enabled,
            )
        )

    return DriftReport(detected=bool(differences), differences=tuple(differences))
