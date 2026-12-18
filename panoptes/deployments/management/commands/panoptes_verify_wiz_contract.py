from django.core.management.base import BaseCommand, CommandError

from panoptes.connectors import ConnectorError
from panoptes.deployments.contracts import verify_connector_contract
from panoptes.rules.models import Platform


class Command(BaseCommand):
    help = "Verify the live Wiz Defend GraphQL schema against the connector contract."

    def handle(self, *args, **options):
        try:
            check = verify_connector_contract(platform=Platform.WIZ_DEFEND)
        except ConnectorError as exc:
            raise CommandError(str(exc)) from exc

        if check.ok:
            self.stdout.write(self.style.SUCCESS("Wiz Defend GraphQL contract verified."))
            return
        for issue in check.issues:
            self.stderr.write(f"contract issue: {issue}")
        raise CommandError(f"Wiz Defend contract check failed with {len(check.issues)} issue(s)")
