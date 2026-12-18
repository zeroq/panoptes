from django.core.management.base import BaseCommand

from panoptes.rules.services import prune_unused_tags


class Command(BaseCommand):
    help = "Delete Tag rows that have no linked rules (audited as tag.prune)."

    def add_arguments(self, parser):
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="List unused tags without deleting them or writing an audit entry.",
        )

    def handle(self, *args, **options):
        names = prune_unused_tags(actor=None, dry_run=options["dry_run"])
        if options["dry_run"]:
            self.stdout.write(f"Unused tags ({len(names)}): {', '.join(names) or 'none'}")
            return
        self.stdout.write(self.style.SUCCESS(f"Pruned {len(names)} unused tag(s)."))
