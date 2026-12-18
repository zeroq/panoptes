from __future__ import annotations

from collections import defaultdict
from datetime import datetime, time, timedelta
from urllib.parse import urlencode

from django.db.models import Count, Q
from django.db.models.functions import TruncWeek
from django.urls import reverse
from django.utils import timezone

from panoptes.deployments.models import (
    ConnectorContractCheck,
    DeploymentState,
    DeploymentTarget,
    TargetEnvironment,
)
from panoptes.rules.models import Platform, Rule, RuleStatus, RuleVersion, Severity, Tag

PUBLISHING_WEEKS = 12
VERSION_ACTIVITY_DAYS = 30


def _catalog_url(**params: object) -> str:
    query = urlencode({key: value for key, value in params.items() if value not in (None, "")})
    base = reverse("rules:list")
    return f"{base}?{query}" if query else base


def build_dashboard_data() -> dict:
    """Build all dashboard metrics with a bounded number of ORM queries."""
    platform_choices = list(Platform.choices)
    status_choices = list(RuleStatus.choices)
    severity_choices = list(Severity.choices)

    status_by_platform = {
        platform: {status: 0 for status, _ in status_choices} for platform, _ in platform_choices
    }
    severity_by_platform = {
        (platform, severity): 0
        for platform, _ in platform_choices
        for severity, _ in severity_choices
    }
    status_totals = {status: 0 for status, _ in status_choices}

    # Query 1: one breakdown query feeds the rule KPIs, platform coverage, and
    # severity matrix.
    breakdown = Rule.objects.values("platform", "status", "severity").annotate(count=Count("id"))
    for row in breakdown:
        platform = row["platform"]
        status = row["status"]
        severity = row["severity"]
        count = row["count"]
        status_by_platform.setdefault(platform, {key: 0 for key, _ in status_choices})
        status_by_platform[platform][status] = status_by_platform[platform].get(status, 0) + count
        status_totals[status] = status_totals.get(status, 0) + count
        severity_by_platform[(platform, severity)] = (
            severity_by_platform.get((platform, severity), 0) + count
        )

    total_rules = sum(status_totals.values())
    published_rules = status_totals.get(RuleStatus.PUBLISHED, 0)
    draft_rules = status_totals.get(RuleStatus.DRAFT, 0)
    archived_rules = status_totals.get(RuleStatus.ARCHIVED, 0)
    active_rules = published_rules + draft_rules
    platforms_with_published = sum(
        1
        for platform, _ in platform_choices
        if status_by_platform.get(platform, {}).get(RuleStatus.PUBLISHED, 0) > 0
    )
    platforms_total = len(platform_choices)

    platform_rows = []
    for platform, platform_name in platform_choices:
        counts = status_by_platform.get(platform, {})
        published = counts.get(RuleStatus.PUBLISHED, 0)
        draft = counts.get(RuleStatus.DRAFT, 0)
        archived = counts.get(RuleStatus.ARCHIVED, 0)
        platform_rows.append(
            {
                "platform": platform,
                "platform_name": platform_name,
                "published": published,
                "draft": draft,
                "archived": archived,
                "active": published + draft,
                "total": published + draft + archived,
                "url": _catalog_url(platform=platform),
                "urls": {
                    "published": _catalog_url(platform=platform, status=RuleStatus.PUBLISHED),
                    "draft": _catalog_url(platform=platform, status=RuleStatus.DRAFT),
                    "archived": _catalog_url(platform=platform, status=RuleStatus.ARCHIVED),
                },
            }
        )

    severity_rows = []
    for platform, platform_name in platform_choices:
        for severity, severity_name in severity_choices:
            severity_rows.append(
                {
                    "platform": platform,
                    "platform_name": platform_name,
                    "severity": severity,
                    "severity_name": severity_name,
                    "count": severity_by_platform.get((platform, severity), 0),
                    "url": _catalog_url(platform=platform, severity=severity),
                }
            )

    # Query 2: top normalized tags, excluding archived rules.
    tag_queryset = (
        Tag.objects.annotate(
            rule_count=Count("rules", filter=~Q(rules__status=RuleStatus.ARCHIVED))
        )
        .filter(rule_count__gt=0)
        .order_by("-rule_count", "name")[:10]
    )
    top_tags = [
        {
            "name": tag.name,
            "count": tag.rule_count,
            "url": _catalog_url(tag=tag.name),
        }
        for tag in tag_queryset
    ]

    # Query 3: deployment coverage and drift over active rules.
    deployment_summary = DeploymentState.objects.aggregate(
        deployed=Count(
            "rule",
            distinct=True,
            filter=Q(remote_id__gt="") & ~Q(rule__status=RuleStatus.ARCHIVED),
        ),
        drifted=Count(
            "id",
            filter=Q(drift__detected=True) & ~Q(rule__status=RuleStatus.ARCHIVED),
        ),
    )
    deployed_rules = deployment_summary["deployed"] or 0
    drift_count = deployment_summary["drifted"] or 0
    not_deployed_rules = max(active_rules - deployed_rules, 0)

    # Query 4: deployment coverage per active target.
    environment_labels = dict(TargetEnvironment.choices)
    platform_labels = dict(platform_choices)
    target_rows = []
    targets = (
        DeploymentTarget.objects.filter(is_active=True)
        .annotate(
            deployed=Count(
                "states__rule",
                distinct=True,
                filter=Q(states__remote_id__gt="") & ~Q(states__rule__status=RuleStatus.ARCHIVED),
            ),
            drifted=Count(
                "states",
                filter=Q(states__drift__detected=True)
                & ~Q(states__rule__status=RuleStatus.ARCHIVED),
            ),
        )
        .order_by("platform", "environment", "name")
        .values("name", "platform", "environment", "deployed", "drifted")
    )
    for target in targets:
        target_rows.append(
            {
                "name": target["name"],
                "platform": target["platform"],
                "platform_name": platform_labels.get(target["platform"], target["platform"]),
                "environment": target["environment"],
                "environment_name": environment_labels.get(
                    target["environment"], target["environment"]
                ),
                "deployed": target["deployed"],
                "drifted": target["drifted"],
                "url": _catalog_url(platform=target["platform"]),
            }
        )

    # Query 5: weekly publishing activity for the last 12 calendar weeks.
    today = timezone.localdate()
    current_week = today - timedelta(days=today.weekday())
    week_starts = [
        current_week - timedelta(weeks=offset) for offset in range(PUBLISHING_WEEKS - 1, -1, -1)
    ]
    start_dt = timezone.make_aware(
        datetime.combine(week_starts[0], time.min),
        timezone.get_current_timezone(),
    )
    weekly_counts: dict[tuple[object, str], int] = defaultdict(int)
    weekly_rows = (
        RuleVersion.objects.filter(created_at__gte=start_dt)
        .annotate(week=TruncWeek("created_at"))
        .values("week", "rule__platform")
        .annotate(count=Count("id"))
    )
    for row in weekly_rows:
        week_value = row["week"]
        week_start = week_value.date() if hasattr(week_value, "date") else week_value
        weekly_counts[(week_start, row["rule__platform"])] += row["count"]

    publishing_weeks = [
        {"key": week_start.isoformat(), "label": week_start.strftime("%b %d")}
        for week_start in week_starts
    ]
    publishing_counts = {
        platform: [weekly_counts.get((week_start, platform), 0) for week_start in week_starts]
        for platform, _ in platform_choices
    }
    publishing_table = [
        {
            "platform": platform,
            "platform_name": platform_name,
            "url": _catalog_url(platform=platform),
            "cells": [
                {
                    "week": week_start.isoformat(),
                    "label": week_start.strftime("%b %d"),
                    "count": weekly_counts.get((week_start, platform), 0),
                }
                for week_start in week_starts
            ],
            "total": sum(publishing_counts[platform]),
        }
        for platform, platform_name in platform_choices
    ]

    # Query 6: versions published in the last 30 days.
    since = timezone.now() - timedelta(days=VERSION_ACTIVITY_DAYS)
    versions_last_30_days = RuleVersion.objects.filter(created_at__gte=since).count()

    kpis = {
        "total_rules": total_rules,
        "active_rules": active_rules,
        "published_rules": published_rules,
        "draft_rules": draft_rules,
        "archived_rules": archived_rules,
        "platforms_with_published": platforms_with_published,
        "platforms_total": platforms_total,
        "deployed_rules": deployed_rules,
        "not_deployed_rules": not_deployed_rules,
        "drift_count": drift_count,
        "versions_last_30_days": versions_last_30_days,
        "active_url": _catalog_url(),
        "published_url": _catalog_url(status=RuleStatus.PUBLISHED),
        "draft_url": _catalog_url(status=RuleStatus.DRAFT),
        "archived_url": _catalog_url(status=RuleStatus.ARCHIVED),
    }

    # Query 7: latest connector schema contract check (surfaced as an alert when drifted).
    contract_check = ConnectorContractCheck.objects.order_by("-created_at").first()
    contract = None
    if contract_check is not None:
        contract = {
            "platform": contract_check.platform,
            "platform_name": contract_check.get_platform_display(),
            "ok": contract_check.ok,
            "issues": list(contract_check.issues),
            "error": contract_check.error,
            "checked_at": contract_check.created_at.isoformat(),
            "checked_at_display": contract_check.created_at.strftime("%Y-%m-%d %H:%M UTC"),
        }

    return {
        "empty": total_rules == 0,
        "kpis": kpis,
        "contract": contract,
        "platforms": platform_rows,
        "statuses": [{"key": key, "label": label} for key, label in status_choices],
        "severity_rows": severity_rows,
        "top_tags": top_tags,
        "publishing": {
            "weeks": publishing_weeks,
            "platforms": [
                {"key": platform, "label": label, "url": _catalog_url(platform=platform)}
                for platform, label in platform_choices
            ],
            "counts": publishing_counts,
        },
        "publishing_table": publishing_table,
        "targets": target_rows,
    }
