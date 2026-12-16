from __future__ import annotations

from datetime import UTC, datetime, timedelta
from io import StringIO

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError

from panoptes.accounts.models import AuditLog
from panoptes.connectors.base import ConnectorTransientError, RuleMetricPoint
from panoptes.deployments.errors import DeploymentError
from panoptes.deployments.models import DeploymentState, DeploymentTarget, TargetEnvironment
from panoptes.rules.models import Platform, Severity
from panoptes.rules.services import create_rule, create_rule_version
from panoptes.telemetry import services
from panoptes.telemetry.models import RuleMetricSample
from panoptes.telemetry.tasks import collect_metrics

pytestmark = pytest.mark.django_db

SHA = "c" * 40
START = datetime(2026, 1, 1, tzinfo=UTC)


@pytest.fixture
def rule(engineer_user):
    return create_rule(
        name="Cloudtrail disable",
        platform=Platform.WIZ_DEFEND,
        severity=Severity.HIGH,
        created_by=engineer_user,
    )


@pytest.fixture
def version(rule, engineer_user):
    return create_rule_version(
        rule=rule,
        body="operation = 'DisableCloudTrail'",
        author=engineer_user,
        commit_sha=SHA,
    )


@pytest.fixture
def target():
    return DeploymentTarget.objects.create(
        platform=Platform.WIZ_DEFEND,
        name="Wiz Production",
        environment=TargetEnvironment.PRODUCTION,
    )


@pytest.fixture
def state(rule, version, target):
    return DeploymentState.objects.create(
        rule=rule,
        target=target,
        current_version=version,
        remote_id="remote-1",
    )


class FakeConnector:
    def __init__(self, points=(), error=None):
        self.points = tuple(points)
        self.error = error
        self.windows = []
        self.closed = False

    def fetch_efficiency_metrics(self, remote_id, *, since, until):
        self.windows.append((remote_id, since, until))
        if self.error is not None:
            raise self.error
        return self.points

    def close(self):
        self.closed = True


def point(timestamp, *, triggers=4, resolved=2, rejected=1):
    return RuleMetricPoint(
        timestamp=timestamp,
        triggers=triggers,
        true_positives=resolved,
        false_positives=rejected,
        resolved=resolved,
        rejected=rejected,
        raw={"detection_ids": ["d-1"]},
    )


def test_collect_metrics_creates_idempotent_samples(state):
    connector = FakeConnector(
        [
            point(START, triggers=5, resolved=3, rejected=1),
            point(START + timedelta(days=1), triggers=8, resolved=2, rejected=4),
        ]
    )

    created = services.collect_metrics_for_state(
        state,
        since=START,
        until=START + timedelta(days=2),
        connector=connector,
    )

    assert created == 2
    assert RuleMetricSample.objects.count() == 2
    sample = RuleMetricSample.objects.get(timestamp=START)
    assert sample.rule == state.rule
    assert sample.rule_version == state.current_version
    assert sample.target == state.target
    assert sample.triggers == 5
    assert sample.true_positive_rate == pytest.approx(0.6)
    assert sample.false_positive_rate == pytest.approx(0.2)
    assert sample.actionable == 4
    assert sample.actionable_rate == pytest.approx(0.8)
    assert sample.raw == {"detection_ids": ["d-1"]}

    again = services.collect_metrics_for_state(
        state,
        since=START,
        until=START + timedelta(days=2),
        connector=connector,
    )

    assert again == 0
    assert RuleMetricSample.objects.count() == 2


def test_collect_metrics_resumes_from_latest_sample(state):
    services.collect_metrics_for_state(
        state,
        since=START,
        until=START + timedelta(days=2),
        connector=FakeConnector([point(START)]),
    )
    connector = FakeConnector([point(START + timedelta(days=3))])

    services.collect_metrics_for_state(
        state,
        until=START + timedelta(days=4),
        connector=connector,
    )

    _, since, until = connector.windows[0]
    assert since == START
    assert until == START + timedelta(days=4)


def test_collect_metrics_uses_lookback_for_first_run(state, settings):
    settings.PANOPTES_METRICS_LOOKBACK_DAYS = 7
    connector = FakeConnector()

    services.collect_metrics_for_state(
        state,
        until=START + timedelta(days=10),
        connector=connector,
    )

    _, since, _ = connector.windows[0]
    assert since == START + timedelta(days=3)


def test_collect_metrics_rejects_invalid_window(state):
    with pytest.raises(ValueError, match="since must be earlier"):
        services.collect_metrics_for_state(
            state,
            since=START + timedelta(days=1),
            until=START,
            connector=FakeConnector(),
        )


def test_collect_metrics_requires_deployed_state(rule, version, target):
    state = DeploymentState.objects.create(
        rule=rule,
        target=target,
        current_version=version,
    )

    with pytest.raises(DeploymentError, match="remote rule id"):
        services.collect_metrics_for_state(state, connector=FakeConnector())


def test_collect_metrics_closes_owned_connector(state, monkeypatch):
    connector = FakeConnector([point(START)])
    monkeypatch.setattr(services, "connector_for_target", lambda target: connector)

    services.collect_metrics_for_state(state, since=START, until=START + timedelta(days=1))

    assert connector.closed is True


def test_collect_all_metrics_reports_errors(rule, version, target, engineer_user, monkeypatch):
    good = DeploymentState.objects.create(
        rule=rule,
        target=target,
        current_version=version,
        remote_id="remote-1",
    )
    other_target = DeploymentTarget.objects.create(
        platform=Platform.WIZ_DEFEND,
        name="Wiz Test",
        environment=TargetEnvironment.TEST,
    )
    DeploymentState.objects.create(
        rule=rule,
        target=other_target,
        current_version=version,
        remote_id="remote-2",
    )
    calls = []

    def connector_for_target(state_target):
        calls.append(state_target.pk)
        if state_target.pk == target.pk:
            return FakeConnector([point(START)])
        return FakeConnector(error=ConnectorTransientError("vendor timeout"))

    monkeypatch.setattr(services, "connector_for_target", connector_for_target)

    result = services.collect_all_metrics(since=START, until=START + timedelta(days=1))

    assert set(calls) == {good.target_id, other_target.pk}
    assert result.states_attempted == 2
    assert result.states_collected == 1
    assert result.samples_created == 1
    assert len(result.errors) == 1
    assert "vendor timeout" in result.errors[0]
    assert AuditLog.objects.filter(action="telemetry.metrics_collected").count() == 1
    assert AuditLog.objects.filter(action="telemetry.metrics_collection_failed").count() == 1


def test_collect_all_metrics_skips_undeployed_states(rule, version, target):
    DeploymentState.objects.create(rule=rule, target=target, current_version=version)
    DeploymentState.objects.create(
        rule=rule,
        target=DeploymentTarget.objects.create(
            platform=Platform.WIZ_DEFEND,
            name="Staging",
            environment=TargetEnvironment.TEST,
        ),
        current_version=version,
    )

    result = services.collect_all_metrics(since=START, until=START + timedelta(days=1))

    assert result.states_attempted == 0


def test_metric_samples_are_immutable(state):
    sample = RuleMetricSample.objects.create(
        rule=state.rule,
        rule_version=state.current_version,
        target=state.target,
        timestamp=START,
        triggers=2,
    )

    sample.triggers = 3
    with pytest.raises(ValueError, match="immutable"):
        sample.save()
    with pytest.raises(ValueError, match="cannot be deleted"):
        sample.delete()


def test_summarize_metric_samples(state):
    RuleMetricSample.objects.create(
        rule=state.rule,
        rule_version=state.current_version,
        target=state.target,
        timestamp=START,
        triggers=10,
        true_positives=5,
        false_positives=2,
        resolved=5,
        rejected=2,
    )
    RuleMetricSample.objects.create(
        rule=state.rule,
        rule_version=state.current_version,
        target=state.target,
        timestamp=START + timedelta(days=1),
        triggers=6,
        true_positives=1,
        false_positives=1,
        resolved=1,
        rejected=1,
    )

    summary = services.summarize_rule(state.rule)

    assert summary.samples == 2
    assert summary.triggers == 16
    assert summary.true_positives == 6
    assert summary.true_positive_percent == pytest.approx(37.5)
    assert summary.false_positive_percent == pytest.approx(18.75)
    assert summary.actionable == 9
    assert summary.actionable_percent == pytest.approx(56.25)


def test_summarize_metric_samples_respects_window(state):
    RuleMetricSample.objects.create(
        rule=state.rule,
        rule_version=state.current_version,
        target=state.target,
        timestamp=START,
        triggers=10,
    )
    RuleMetricSample.objects.create(
        rule=state.rule,
        rule_version=state.current_version,
        target=state.target,
        timestamp=START + timedelta(days=5),
        triggers=20,
    )

    summary = services.summarize_metric_samples(
        target=state.target,
        since=START + timedelta(days=1),
    )

    assert summary.samples == 1
    assert summary.triggers == 20
    assert summary.true_positive_rate == 0.0


def test_collect_metrics_task_parses_iso_window(monkeypatch):
    captured = {}
    expected = services.MetricCollectionResult(states_attempted=1, states_collected=1)
    monkeypatch.setattr(
        services,
        "collect_all_metrics",
        lambda **kwargs: captured.update(kwargs) or expected,
    )

    result = collect_metrics(
        since="2026-01-01T00:00:00+00:00",
        until="2026-01-02T00:00:00+00:00",
        lookback_days=3,
    )

    assert captured["since"] == START
    assert captured["until"] == START + timedelta(days=1)
    assert captured["lookback_days"] == 3
    assert result == {
        "states_attempted": 1,
        "states_collected": 1,
        "samples_created": 0,
        "errors": [],
    }


def test_collect_metrics_command_dry_run_and_queue(state, monkeypatch):
    queued = []
    monkeypatch.setattr(
        "panoptes.telemetry.management.commands.panoptes_collect_metrics.collect_metrics.delay",
        lambda **kwargs: queued.append(kwargs),
    )

    dry_run_output = StringIO()
    call_command("panoptes_collect_metrics", dry_run=True, stdout=dry_run_output)
    assert "would collect: 1" in dry_run_output.getvalue()
    assert queued == []

    output = StringIO()
    call_command("panoptes_collect_metrics", since="2026-01-01T00:00:00+00:00", stdout=output)

    assert "queued: metrics collection" in output.getvalue()
    assert queued == [
        {
            "since": "2026-01-01T00:00:00+00:00",
            "until": None,
            "lookback_days": None,
        }
    ]


def test_collect_metrics_command_sync(monkeypatch, state):
    expected = services.MetricCollectionResult(
        states_attempted=2,
        states_collected=1,
        samples_created=3,
        errors=("boom",),
    )
    monkeypatch.setattr(services, "collect_all_metrics", lambda **kwargs: expected)

    output = StringIO()
    error = StringIO()
    call_command("panoptes_collect_metrics", sync=True, stdout=output, stderr=error)

    assert "collected: 1/2 (samples: 3)" in output.getvalue()
    assert "error: boom" in error.getvalue()


def test_collect_metrics_command_rejects_bad_window():
    with pytest.raises(CommandError):
        call_command("panoptes_collect_metrics", since="yesterday")
