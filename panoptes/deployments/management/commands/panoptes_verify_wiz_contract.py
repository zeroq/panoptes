from django.core.management.base import BaseCommand, CommandError

from panoptes.connectors import ConnectorError, get_connector
from panoptes.rules.models import Platform


class Command(BaseCommand):
    help = "Verify the live Wiz Defend GraphQL schema against the connector contract."

    def handle(self, *args, **options):
        connector = None
        try:
            connector = get_connector(Platform.WIZ_DEFEND)
            report = connector.verify_contract()
        except ConnectorError as exc:
            raise CommandError(str(exc)) from exc
        finally:
            if connector is not None:
                connector.close()

        if report.ok:
            self.stdout.write(self.style.SUCCESS("Wiz Defend GraphQL contract verified."))
            return
        for issue in report.issues:
            self.stderr.write(f"contract issue: {issue}")
        raise CommandError(f"Wiz Defend contract check failed with {len(report.issues)} issue(s)")
