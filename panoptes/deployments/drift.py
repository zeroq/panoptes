from __future__ import annotations

from collections.abc import Sequence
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
    has_description_marker = payload.metadata.marker in remote_state.description
    has_tag_marker = payload.metadata.tag in remote_state.tags
    if not has_description_marker and not has_tag_marker:
        differences.append(
            DriftDifference(
                field="metadata",
                expected=payload.metadata.marker,
                actual="missing Panoptes marker",
            )
        )
    elif has_description_marker and actual_description != expected_description:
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


def compare_managed_override(
    remote_state: RemoteRuleState,
    *,
    enabled: bool | None = None,
    generate_issue: bool | None = None,
    scope_exclusions: Sequence[str] | None = None,
) -> DriftReport:
    """Compare only the managed-override fields that were explicitly requested.

    Managed rules have no Panoptes-authored query/metadata, so drift is limited to
    enabled state, issue generation, and scope exclusions.
    """
    differences: list[DriftDifference] = []
    if not remote_state.is_managed:
        differences.append(
            DriftDifference(
                field="kind",
                expected="managed",
                actual=remote_state.kind or "custom",
            )
        )

    if enabled is not None and remote_state.enabled != enabled:
        differences.append(
            DriftDifference(field="enabled", expected=enabled, actual=remote_state.enabled)
        )

    if generate_issue is not None and remote_state.generate_issue != generate_issue:
        differences.append(
            DriftDifference(
                field="generate_issue",
                expected=generate_issue,
                actual=remote_state.generate_issue,
            )
        )

    if scope_exclusions is not None:
        expected = tuple(sorted(set(scope_exclusions)))
        actual = tuple(sorted(set(remote_state.scope_exclusions)))
        if expected != actual:
            differences.append(
                DriftDifference(
                    field="scope_exclusions",
                    expected=", ".join(expected),
                    actual=", ".join(actual),
                )
            )

    return DriftReport(detected=bool(differences), differences=tuple(differences))
