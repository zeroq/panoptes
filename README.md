# Panoptes

Panoptes is a self-hosted control plane for detection rules across security platforms.
It keeps rules in Git, tracks every change as an immutable version, deploys them to
vendor environments, and reports how well they perform in production.

> Early-stage project: core rule, deployment, connector, and telemetry flows exist,
> but APIs and vendor contracts are still being hardened.

## What it is

- **Git-backed detection-as-code.** Rules live under `rules/<platform>/<rule-id>/`
  in Git and are imported with `panoptes_sync_git`. Engineers can also run the
  import on demand with the **Sync from Git** button on `/rules/`.
- **Immutable history.** Publishing creates a semantic version (`0.1.0`, `0.1.1`, …)
  plus a Git commit. Versions are never edited or deleted; changes create new versions.
  Git sync adopts unindexed commits when possible and surfaces remaining orphaned
  commits in the rule history/diff UI.
- **Deployment control plane.** Targets map a platform to one vendor environment.
  Deploy, rollback, and drift checks run asynchronously; transient vendor failures
  retry with bounded exponential backoff (`Retry-After` is honored) and every retry
  is audited.
- **Vendor-neutral connectors.** Adapters implement a shared interface
  (`validate_rule`, `deploy_rule`, `set_rule_status`, `fetch_deployed_state`,
  `fetch_efficiency_metrics`). The first adapter targets Wiz Defend.
- **Efficiency telemetry.** Trigger and issue outcomes are collected per rule and
  target, then summarised as true/false positive and actionable rates.
- **RBAC + audit.** Three roles (`admin`, `engineer`, `viewer`) and an immutable
  `AuditLog` for every state change.

## What it should be used for

Use Panoptes to:

- review, validate, and publish detection rules through a web UI instead of
  hand-editing vendor consoles;
- keep an auditable, versioned trail from a Git commit to what is deployed where;
- roll back a bad rule to a known-good version without losing history;
- spot noisy or ineffective rules using correlated vendor metrics;
- manage multiple platforms and environments through one consistent workflow.

It is **not** a SIEM, a detection content marketplace, or a replacement for vendor
consoles. It orchestrates rules that live in your own Git repository and vendor tenants.

## Quick start

Requirements: Python 3.12+, Git, and a rules Git repository (optional for local use).

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements/dev.txt
cp -n .env.example .env      # fill in secrets
python manage.py migrate
python manage.py createsuperuser
python manage.py runserver
```

Open `/rules/` for the catalog and `/admin/` for administration. Log in through
`/accounts/login/`; new users default to the `viewer` role. Engineers can pull the
configured rules repository and import changes with **Sync from Git** on the catalog
page; the command below remains available for automation and dry runs.

Useful commands:

```bash
pytest
pytest --reuse-db --ds=panoptes.config.settings.test_postgres tests/test_rules_concurrency.py  # local PostgreSQL locking tests
ruff check . && ruff format --check .
./scripts/build_css.sh                 # rebuild Tailwind CSS after template changes
python manage.py panoptes_sync_git     # import rules from Git (or use /rules/ → Sync from Git)
python manage.py panoptes_sync_git --dry-run  # preview without writing
python manage.py panoptes_check_drift  # queue drift checks
python manage.py panoptes_collect_metrics --sync
python manage.py panoptes_prune_tags --dry-run
python manage.py panoptes_merge_tags old-tag new-tag
```

CI (`.github/workflows/ci.yml`) runs the full SQLite suite and a PostgreSQL 16
service job for the rule-publishing concurrency tests. For local PostgreSQL runs,
set `POSTGRES_HOST`, `POSTGRES_PORT`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, and
`POSTGRES_TEST_NAME` in `.env` and use the `test_postgres` settings module shown above (it uses that database directly with `--reuse-db`).

## Configuration

All credentials come from environment variables documented in `.env.example`
(vendor OAuth clients, the rules Git URL/branch/path, and Celery/Channels settings).
Never commit secrets. Production uses `panoptes.config.settings.prod` with
`DATABASE_URL`, PostgreSQL 16+, and `DJANGO_SECRET_KEY`.

Vendor pushes include a Panoptes metadata marker
(`[panoptes_id:<uuid> | v<version> | commit:<sha>]`) used for drift detection and
telemetry correlation.

Connector payload safety caps (Panoptes-side, pending live vendor verification):

| Connector | Description | Tags |
| --- | --- | --- |
| Wiz Defend | 1024 chars; the marker is preserved and only the base text is truncated | max 256 chars per tag, max 50 tags |

Descriptions that exceed the cap are truncated without cutting the metadata marker.
Over-long tags and markers that cannot fit are rejected before any vendor HTTP call.
The caps live on each connector class (`max_description_length`, `max_tag_length`,
`max_tags`).

## Documentation

- `AGENTS.md` — architecture, module contracts, and operational rules.
- `docs/wiz-defend-contract.md` — Wiz Defend GraphQL contract, permissions, limits, and live verification.
- `STYLEGUIDE.md` — UI/UX conventions (dark theme, keyboard shortcuts, dialogs).
- `.env.example` — canonical configuration variables.
