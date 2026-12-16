from __future__ import annotations

from datetime import timedelta

import pytest
from django.urls import reverse
from django.utils import timezone

from panoptes.deployments.models import DeploymentTarget, TargetEnvironment
from panoptes.rules.models import Platform, Severity
from panoptes.rules.services import create_rule, create_rule_version
from panoptes.telemetry.models import RuleMetricSample

pytestmark = pytest.mark.django_db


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
    )


@pytest.fixture
def target():
    return DeploymentTarget.objects.create(
        platform=Platform.WIZ_DEFEND,
        name="Wiz Production",
        environment=TargetEnvironment.PRODUCTION,
    )


@pytest.fixture
def test_target():
    return DeploymentTarget.objects.create(
        platform=Platform.WIZ_DEFEND,
        name="Wiz Test",
        environment=TargetEnvironment.TEST,
    )


def sample(rule, version, target, *, timestamp=None, triggers, true_positives, false_positives):
    return RuleMetricSample.objects.create(
        rule=rule,
        rule_version=version,
        target=target,
        timestamp=timestamp or timezone.now() - timedelta(hours=1),
        triggers=triggers,
        true_positives=true_positives,
        false_positives=false_positives,
        resolved=true_positives,
        rejected=false_positives,
    )


def test_rule_detail_renders_efficiency_summary(
    rule,
    version,
    target,
    test_target,
    viewer_user,
    client,
):
    sample(
        rule,
        version,
        target,
        triggers=10,
        true_positives=6,
        false_positives=2,
    )
    sample(
        rule,
        version,
        test_target,
        triggers=5,
        true_positives=1,
        false_positives=1,
    )
    client.force_login(viewer_user)

    response = client.get(reverse("rules:detail", args=[rule.pk]))

    assert response.status_code == 200
    assert b"Rule efficiency" in response.content
    assert b"Last 30 days" in response.content
    summary = response.context["metric_summary"]
    assert summary.samples == 2
    assert summary.triggers == 15
    assert summary.true_positives == 7
    assert summary.false_positives == 3
    assert {row["target"] for row in response.context["metric_rows"]} == {target, test_target}
    assert b"46.7%" in response.content
    assert b"60.0%" in response.content
    assert b"Wiz Production" in response.content
    assert b"Wiz Test" in response.content
    assert b"All samples" not in response.content


def test_rule_detail_renders_efficiency_empty_state(rule, viewer_user, client):
    client.force_login(viewer_user)

    response = client.get(reverse("rules:detail", args=[rule.pk]))

    assert response.status_code == 200
    assert b"No efficiency samples" in response.content
    assert b"panoptes_collect_metrics --sync" in response.content
    assert response.context["metric_summary"].samples == 0
    assert response.context["metric_rows"] == []


def test_rule_detail_efficiency_respects_window(rule, version, target, viewer_user, client):
    sample(
        rule,
        version,
        target,
        timestamp=timezone.now() - timedelta(days=40),
        triggers=3,
        true_positives=1,
        false_positives=1,
    )
    client.force_login(viewer_user)

    response = client.get(reverse("rules:detail", args=[rule.pk]))

    assert response.context["metric_summary"].samples == 0
    assert response.context["metric_rows"] == []


def test_admin_sees_sample_link(rule, admin_user, client):
    admin_user.is_staff = True
    admin_user.save(update_fields=["is_staff"])
    client.force_login(admin_user)

    response = client.get(reverse("rules:detail", args=[rule.pk]))

    assert b"All samples" in response.content
