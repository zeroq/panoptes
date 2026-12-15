# AGENTS.md — Panoptes

## Current state (read first)
- Scaffolded: Django 5.2 project under `panoptes/`, settings `dev`/`prod`, Ninja API at `/api/` (`/api/health`), `accounts` app (custom `User` with roles, RBAC decorators/mixins, immutable `AuditLog`), base dark templates, Tailwind, pytest suite.
- Not built yet: `rules/`, `deployments/`, `connectors/`, `telemetry/`, rule/telemetry models, Celery tasks, Channels consumers.
- Python target is 3.12+; local `.venv` is Python 3.14. `daphne` is intentionally not installed (`cbor2` has no py3.14 wheel), so `runserver` is WSGI and does not serve WebSockets yet — use an ASGI server before adding Channels consumers.
- Git repo initialized on `main`; `.env`, `.venv`, `db.sqlite3`, `rules_repo/`, `.cache/` are ignored.

## Source of truth
- `STYLEGUIDE.md` — UI/UX source of truth (dark-only palette, keyboard shortcuts, icons, `<dialog>` rules). Follow it; don't re-derive styling.
- `.env.example` — canonical env var names/defaults. Copy to `.env`; never hardcode secrets.
- This file — backend/architecture contract.

## Intended layout
Django apps under a `panoptes/` package: `config/` (settings dev/prod, ASGI/WSGI, Celery), `rules/`, `deployments/`, `connectors/`, `telemetry/`, `accounts/`. Top-level `templates/`, `static/`, `rules_repo/` (git clone of rules), `tests/`, `requirements/{base,dev,prod}.txt`.

## Setup & commands
Run from repo root; `manage.py` defaults to `panoptes.config.settings.dev` (SQLite).
```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements/dev.txt
cp -n .env.example .env
python manage.py migrate
python manage.py createsuperuser
python manage.py runserver
pytest                                   # full suite
pytest tests/test_accounts.py::test_name # single test
ruff check . && ruff format --check .    # lint, then format check
./scripts/build_css.sh                   # rebuild static/css/app.css
```
- **No Node/npm.** Tailwind uses the standalone CLI; `scripts/build_css.sh` downloads the pinned binary to `.cache/`. Re-run it after changing templates/classes. `static/css/app.css` is generated and committed.
- Dev settings: `panoptes.config.settings.dev` (SQLite). Prod: `panoptes.config.settings.prod` (`DATABASE_URL`, PostgreSQL 16+, requires `DJANGO_SECRET_KEY`).
- Admin site at `/admin/`; app login at `/accounts/login/` (roles: `admin`, `engineer`, `viewer`). New users default to `viewer`.
- Planned management commands: `panoptes_sync_git`, `panoptes_check_drift`, `panoptes_collect_metrics` (implement under `panoptes/<app>/management/commands/`).

## Non-obvious backend rules
- **DB portability:** no raw SQLite/Postgres-specific SQL; no `ArrayField`/`pg_trgm`/`Distinct ON` without a SQLite-safe fallback. Use ORM `JSONField`/`UUIDField`/`DateTimeField`, timezone-aware (`USE_TZ=True`).
- **Vendor connectors** (`panoptes/connectors/`) implement `BasePlatformConnector`: `validate_rule`, `deploy_rule`, `set_rule_status`, `fetch_deployed_state`, `fetch_efficiency_metrics`. Return typed results (`ValidationResult`, `DeploymentResult`, `RemoteRuleState`, `RuleMetricPoint`).
- **No synchronous vendor calls in request/response cycles** except fast syntax validation (`verifyRule`). Deployments, rollbacks, drift and metric syncs run in Celery; push progress over Django Channels.
- **Inject Panoptes metadata** into every pushed rule (description/tags): `[panoptes_id:<uuid> | v<version> | commit:<sha>]` — required for telemetry correlation and drift detection.
- **Immutability:** published `RuleVersion` records never mutate. Any edit (query, metadata, exceptions) creates a new semver-bumped `RuleVersion` + git commit. Rollback creates a new deployment/revert commit; never delete history.
- **Wiz Defend:** support both custom detection rules and overrides of built-in managed rules (enabled state, issue generation, scope exclusions). Efficiency = correlate triggers with Wiz Issues and their resolution (`RESOLVED` vs `REJECTED`/FP).
- **Security:** all state-changing actions write to an immutable `AuditLog` with user attribution. Credentials only via env (Fernet `PANOPTES_ENCRYPTION_KEY` for any DB-stored connector secrets).
- **Tests:** mock vendor HTTP/GraphQL (`respx`/`unittest.mock`); cover success and error paths (rate limits, invalid YARA-L/Rego/CQL, expired OAuth).

## Frontend rules an agent will otherwise violate
- Dark mode only; every status/severity needs **text + icon**, never color alone.
- **Never** use `window.confirm/alert/prompt`. Use styled `<dialog>` with Esc-close, focus trap, focus return. Confirm before LIVE deploy, rollback, disabling active rules, or overwriting drift.
- HTMX actions must degrade to plain CSRF-protected Django `POST` forms.
- Full palette, shortcut map, and icon vocabulary: see `STYLEGUIDE.md`.
