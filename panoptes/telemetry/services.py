from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from django.conf import settings
from django.db import transaction
from django.db.models import Count, Sum
from django.utils import timezone

from panoptes.accounts.audit import record_audit
from panoptes.connectors.base import BasePlatformConnector, ConnectorError
from panoptes.deployments.connectors import connector_for_target
from panoptes.deployments.errors import DeploymentError
from panoptes.deployments.models import DeploymentState, DeploymentTarget
from panoptes.rules.models import Rule
from panoptes.telemetry.models import RuleMetricSample


@dataclass(frozen=True)
class MetricSummary:
    samples: int = 0
    triggers: int = 0
    true_positives: int = 0
    false_positives: int = 0
    resolved: int = 0
    rejected: int = 0

    @property
    def actionable(self) -> int:
        return self.resolved + self.rejected

    @property
    def true_positive_rate(self) -> float | None:
        return _rate(self.true_positives, self.triggers)

    @property
    def false_positive_rate(self) -> float | None:
        return _rate(self.false_positives, self.triggers)

    @property
    def actionable_rate(self) -> float:
        return _rate(self.actionable, self.triggers) or 0.0

    @property
    def true_positive_percent(self) -> float:
        return (self.true_positive_rate or 0.0) * 100

    @property
    def false_positive_percent(self) -> float:
        return (self.false_positive_rate or 0.0) * 100

    @property
    def actionable_percent(self) -> float:
        return self.actionable_rate * 100


@dataclass(frozen=True)
class MetricCollectionResult:
    states_attempted: int = 0
    states_collected: int = 0
    samples_created: int = 0
    errors: tuple[str, ...] = ()


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _collection_window(
    state: DeploymentState,
    *,
    since: datetime | None,
    until: datetime | None,
    lookback_days: int | None,
) -> tuple[datetime, datetime]:
    until_value = _aware(until or timezone.now())
    if since is None:
        latest = (
            RuleMetricSample.objects.filter(rule=state.rule, target=state.target)
            .order_by("-timestamp")
            .first()
        )
        if latest is not None:
            since_value = latest.timestamp
        else:
            days = lookback_days or settings.PANOPTES_METRICS_LOOKBACK_DAYS
            since_value = until_value - timedelta(days=days)
    else:
        since_value = _aware(since)

    if since_value > until_value:
        raise ValueError("since must be earlier than or equal to until")
    return since_value, until_value


def collect_metrics_for_state(
    state: DeploymentState,
    *,
    since: datetime | None = None,
    until: datetime | None = None,
    connector: BasePlatformConnector | None = None,
    lookback_days: int | None = None,
) -> int:
    if state.current_version is None:
        raise DeploymentError("Deployment state has no current rule version")
    if not state.remote_id:
        raise DeploymentError("Deployment state has no remote rule id")

    since_value, until_value = _collection_window(
        state,
        since=since,
        until=until,
        lookback_days=lookback_days,
    )
    owns_connector = connector is None
    connector = connector or connector_for_target(state.target)
    created_count = 0
    try:
        points = connector.fetch_efficiency_metrics(
            state.remote_id,
            since=since_value,
            until=until_value,
        )
        with transaction.atomic():
            for point in points:
                timestamp = _aware(point.timestamp)
                _sample, created = RuleMetricSample.objects.get_or_create(
                    rule=state.rule,
                    target=state.target,
                    timestamp=timestamp,
                    defaults={
                        "rule_version": state.current_version,
                        "triggers": point.triggers,
                        "true_positives": point.true_positives,
                        "false_positives": point.false_positives,
                        "resolved": point.resolved,
                        "rejected": point.rejected,
                        "raw": dict(point.raw or {}),
                    },
                )
                created_count += int(created)
    finally:
        if owns_connector:
            connector.close()

    record_audit(
        None,
        "telemetry.metrics_collected",
        target=state,
        metadata={
            "samples": created_count,
            "since": since_value.isoformat(),
            "until": until_value.isoformat(),
            "target": state.target.name,
        },
    )
    return created_count


def collect_all_metrics(
    *,
    since: datetime | None = None,
    until: datetime | None = None,
    lookback_days: int | None = None,
) -> MetricCollectionResult:
    states = (
        DeploymentState.objects.select_related("rule", "target", "current_version")
        .exclude(remote_id="")
        .filter(current_version__isnull=False)
        .order_by("rule_id", "target_id")
    )
    attempted = 0
    collected = 0
    samples_created = 0
    errors: list[str] = []

    for state in states:
        attempted += 1
        try:
            created = collect_metrics_for_state(
                state,
                since=since,
                until=until,
                lookback_days=lookback_days,
            )
        except (ConnectorError, DeploymentError) as exc:
            message = f"{state.rule.name} / {state.target.name}: {exc}"
            errors.append(message)
            record_audit(
                None,
                "telemetry.metrics_collection_failed",
                target=state,
                metadata={
                    "error": str(exc),
                    "target": state.target.name,
                },
            )
        else:
            collected += 1
            samples_created += created

    return MetricCollectionResult(
        states_attempted=attempted,
        states_collected=collected,
        samples_created=samples_created,
        errors=tuple(errors),
    )


def summarize_metric_samples(
    *,
    rule: Rule | None = None,
    target: DeploymentTarget | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
) -> MetricSummary:
    queryset: Any = RuleMetricSample.objects.all()
    if rule is not None:
        queryset = queryset.filter(rule=rule)
    if target is not None:
        queryset = queryset.filter(target=target)
    if since is not None:
        queryset = queryset.filter(timestamp__gte=_aware(since))
    if until is not None:
        queryset = queryset.filter(timestamp__lte=_aware(until))

    totals = queryset.aggregate(
        samples=Count("id"),
        triggers=Sum("triggers"),
        true_positives=Sum("true_positives"),
        false_positives=Sum("false_positives"),
        resolved=Sum("resolved"),
        rejected=Sum("rejected"),
    )
    return MetricSummary(
        samples=int(totals["samples"] or 0),
        triggers=int(totals["triggers"] or 0),
        true_positives=int(totals["true_positives"] or 0),
        false_positives=int(totals["false_positives"] or 0),
        resolved=int(totals["resolved"] or 0),
        rejected=int(totals["rejected"] or 0),
    )


def summarize_rule(
    rule: Rule,
    *,
    since: datetime | None = None,
    until: datetime | None = None,
) -> MetricSummary:
    return summarize_metric_samples(rule=rule, since=since, until=until)


def _rate(numerator: int, denominator: int) -> float | None:
    if denominator == 0:
        return None
    return numerator / denominator
