from django.core.management.base import BaseCommand, CommandError

from panoptes.rules.models import Tag
from panoptes.rules.services import merge_tags


class Command(BaseCommand):
    help = "Relink rules from one tag to another and delete the source tag."

    def add_arguments(self, parser):
        parser.add_argument("source", help="Name of the tag to merge from (deleted).")
        parser.add_argument("target", help="Name of the tag to merge into (kept).")

    def handle(self, *args, **options):
        source = Tag.objects.filter(name=options["source"]).first()
        target = Tag.objects.filter(name=options["target"]).first()
        if source is None:
            raise CommandError(f"Source tag not found: {options['source']}")
        if target is None:
            raise CommandError(f"Target tag not found: {options['target']}")
        if source.pk == target.pk:
            raise CommandError("Source and target tags must differ")
        count = merge_tags(source=source, target=target, actor=None)
        self.stdout.write(
            self.style.SUCCESS(f"Merged {source.name} into {target.name} across {count} rule(s).")
        )
