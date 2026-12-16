from __future__ import annotations

import logging

from celery import shared_task
from django.core.exceptions import ValidationError
from django.utils.dateparse import parse_datetime

from panoptes.telemetry import services

logger = logging.getLogger(__name__)


def _parse_timestamp(value, option: str):
    if value is None or not isinstance(value, str):
        return value
    parsed = parse_datetime(value)
    if parsed is None:
        raise ValidationError(f"{option} must be an ISO 8601 timestamp")
    return parsed


@shared_task
def collect_metrics(*, since=None, until=None, lookback_days=None) -> dict:
    result = services.collect_all_metrics(
        since=_parse_timestamp(since, "since"),
        until=_parse_timestamp(until, "until"),
        lookback_days=lookback_days,
    )
    if result.errors:
        logger.warning(
            "Metric collection completed with errors",
            extra={"errors": result.errors},
        )
    return {
        "states_attempted": result.states_attempted,
        "states_collected": result.states_collected,
        "samples_created": result.samples_created,
        "errors": list(result.errors),
    }
