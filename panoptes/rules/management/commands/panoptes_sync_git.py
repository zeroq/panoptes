from django.core.management.base import BaseCommand, CommandError

from panoptes.rules.repository import sync_rules


class Command(BaseCommand):
    help = "Sync detection rules from the Git-backed rules repository into the database."

    def add_arguments(self, parser):
        parser.add_argument(
            "--repo-path",
            default=None,
            help="Local clone path (defaults to PANOPTES_RULES_LOCAL_PATH).",
        )
        parser.add_argument(
            "--remote-url",
            default=None,
            help="Git remote URL (defaults to PANOPTES_RULES_GIT_URL).",
        )
        parser.add_argument(
            "--branch",
            default=None,
            help="Git branch (defaults to PANOPTES_RULES_GIT_BRANCH).",
        )
        parser.add_argument(
            "--no-pull",
            action="store_true",
            help="Skip fetching/pulling the remote before syncing.",
        )
        parser.add_argument(
            "--rules-subdir",
            default="rules",
            help="Directory inside the repository that contains rule metadata (default: rules).",
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Report what would be created, updated, skipped, or archived without writing.",
        )

    def handle(self, *args, **options):
        try:
            result = sync_rules(
                repo_path=options["repo_path"],
                remote_url=options["remote_url"],
                branch=options["branch"],
                pull=not options["no_pull"],
                rules_subdir=options["rules_subdir"],
                dry_run=options["dry_run"],
            )
        except Exception as exc:  # noqa: BLE001
            raise CommandError(str(exc)) from exc

        if options["dry_run"]:
            self.stdout.write("dry run: no changes written")
        for label in ("created", "updated", "skipped", "archived"):
            self.stdout.write(f"{label}: {len(getattr(result, label))}")
        self.stdout.write(f"reconciled commits: {len(result.adopted_commits)}")
        for entry in result.adopted_commits:
            self.stdout.write(f"reconciled commit: {entry}")
        self.stdout.write(f"orphaned commits: {len(result.orphaned_commits)}")
        for sha in result.orphaned_commits:
            self.stdout.write(f"orphaned commit: {sha}")
        self.stdout.write(f"skipped archived status: {len(result.skipped_archived_statuses)}")
        for path in result.skipped_archived_statuses:
            self.stdout.write(f"archived status kept: {path}")
        for rule_id in result.archived:
            self.stdout.write(f"archived rule: {rule_id}")
        for email in result.unmapped_authors:
            self.stdout.write(f"unmapped author: {email}")
        for error in result.errors:
            self.stderr.write(f"error: {error}")

        if result.errors:
            raise CommandError(f"{len(result.errors)} rule(s) failed to sync")
