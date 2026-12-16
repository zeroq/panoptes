from django.core.management.base import BaseCommand

from panoptes.deployments.models import DeploymentState
from panoptes.deployments.services import queue_all_drift_checks
from panoptes.deployments.tasks import check_deployment_drift


class Command(BaseCommand):
    help = "Queue drift checks for every deployed rule target."

    def add_arguments(self, parser):
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Report how many drift checks would be queued without queuing them.",
        )

    def handle(self, *args, **options):
        if options["dry_run"]:
            count = DeploymentState.objects.exclude(remote_id="").count()
            self.stdout.write(f"would queue: {count}")
            return

        deployments = queue_all_drift_checks()
        for deployment in deployments:
            check_deployment_drift.delay(str(deployment.pk))
        self.stdout.write(f"queued: {len(deployments)}")
