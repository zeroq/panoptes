from __future__ import annotations

from datetime import datetime

from django.core.management.base import BaseCommand, CommandError
from django.utils.dateparse import parse_datetime

from panoptes.deployments.models import DeploymentState
from panoptes.telemetry import services
from panoptes.telemetry.tasks import collect_metrics


def _parse_timestamp(value: str, option: str) -> datetime:
    parsed = parse_datetime(value)
    if parsed is None:
        raise CommandError(f"--{option} must be an ISO 8601 timestamp")
    return parsed


class Command(BaseCommand):
    help = "Collect rule efficiency metrics for every deployed rule target."

    def add_arguments(self, parser):
        parser.add_argument(
            "--since",
            help="ISO 8601 start of the collection window (defaults to the last sample).",
        )
        parser.add_argument(
            "--until",
            help="ISO 8601 end of the collection window (defaults to now).",
        )
        parser.add_argument(
            "--lookback-days",
            type=int,
            help="Days to fetch on a rule's first collection (defaults to the setting).",
        )
        parser.add_argument(
            "--sync",
            action="store_true",
            help="Collect metrics in this process instead of queuing a Celery task.",
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Report how many deployment states would be collected without collecting.",
        )

    def handle(self, *args, **options):
        since = _parse_timestamp(options["since"], "since") if options["since"] else None
        until = _parse_timestamp(options["until"], "until") if options["until"] else None
        lookback_days = options["lookback_days"]
        if lookback_days is not None and lookback_days < 1:
            raise CommandError("--lookback-days must be a positive integer")

        if options["dry_run"]:
            count = (
                DeploymentState.objects.exclude(remote_id="")
                .filter(current_version__isnull=False)
                .count()
            )
            self.stdout.write(f"would collect: {count}")
            return

        if options["sync"]:
            result = services.collect_all_metrics(
                since=since,
                until=until,
                lookback_days=lookback_days,
            )
            self.stdout.write(
                "collected: "
                f"{result.states_collected}/{result.states_attempted} "
                f"(samples: {result.samples_created})"
            )
            for error in result.errors:
                self.stderr.write(f"error: {error}")
            return

        collect_metrics.delay(
            since=since.isoformat() if since else None,
            until=until.isoformat() if until else None,
            lookback_days=lookback_days,
        )
        self.stdout.write("queued: metrics collection")
