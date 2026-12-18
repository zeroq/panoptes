# AGENTS.md — Panoptes

## Current state (read first)
- Scaffolded: Django 5.2 project under `panoptes/`, settings `dev`/`prod`, Ninja API at `/api/` (`/api/health`), `accounts` app (custom `User` with roles, RBAC decorators/mixins, immutable `AuditLog`), `rules` app (`Rule`, immutable `RuleVersion` with semver, `RuleException`, publishing services, archive/restore, normalized tag index, Git sync via `panoptes_sync_git`, catalog/editor/diff/publish UI at `/rules/`), `connectors` app (`BasePlatformConnector`, typed results/errors, Wiz Defend adapter), `deployments` app (targets, state/history, deploy/rollback/drift Celery tasks, Channels progress consumer, `panoptes_check_drift`), `telemetry` app (immutable `RuleMetricSample`, efficiency collection via `panoptes_collect_metrics`, summary/rate helpers, 30-day efficiency panel on the rule detail page), base dark templates, Tailwind, pytest suite.
- The rule catalog (`/rules/`) has an engineer-only **Sync from Git** button (`rules:sync`, CSRF-protected POST) that runs `sync_rules(actor=request.user)` on demand without requiring `--dry-run`/CLI; it audits `rule.sync_git` with created/updated/archived/reconciled/orphaned/error counts (or `status: error` + exception type) and reports the summary or error via Django messages.
- Managed Wiz rules are represented by a nullable `Deployment.rule_version`: `DeploymentState.remote_kind` plus desired `enabled`/`generate_issue`/`scope_exclusions` values link a target to a managed remote id without a local rule body. Deploy/rollback/drift tasks route managed rows through `update_managed_override`/`compare_managed_override`; the rule detail panel provides a confirmed override editor and previous-override rollback, and disabled managed overrides settle in `DeploymentStatus.DISABLED`.
- Wiz contract verification persists immutable `ConnectorContractCheck` rows (pass/fail/issues/error), runs weekly through the `verify_wiz_contract` Celery beat task, surfaces the latest result on the dashboard, and supports `PANOPTES_CONTRACT_ALERT_EMAILS`/`PANOPTES_CONTRACT_ALERT_WEBHOOK_URL` alerting. The manual command and live tests stay read-only.
- Connectors may opt into `allow_tags_only_metadata` when a vendor description cap cannot fit the marker (Wiz Defend does): the description is truncated without the marker, the marker tag carries correlation metadata, and drift/fetch parse the tag marker as a fallback.
- Vendor payload trimming is reported instead of hidden: `BasePlatformConnector` produces a `PayloadFitReport`, Wiz `deploy_rule` surfaces `description_truncated`/`dropped_tags` on `DeploymentResult`, `complete_deployment` records the counts in `deployment.succeeded` audit metadata, and the rule detail deployment panel warns before deploying when caps will trim the push.
- Tag writes stay consistent across bulk paths: `RuleQuerySet.update()`/`bulk_update()`/`bulk_create()` normalize tags and resync `tag_links`, and `panoptes.rules.services.sync_rule_tags` repairs rules after raw SQL or `_base_manager` writes. Git-removal archives restored by sync return to their pre-archive status (`rule.restore`), not a stale `rule.yaml` status. Unused tags can be pruned and duplicate tags merged via audited services/admin actions/management commands (`panoptes_prune_tags`, `panoptes_merge_tags`).
- Archiving offers an opt-in "also disable active deployments" checkbox in the rule detail confirm dialog: per deployed target it queues a `DeploymentAction.DISABLE` row (`set_rule_status(enabled=false)` via Celery, outcome recorded in deployment history and `DeploymentStatus.DISABLED`).
- Postgres row-locking concurrency coverage runs in CI against a PostgreSQL 16 service (`tests/test_rules_concurrency.py`); SQLite still exercises the retry/backoff path. Local Postgres runs use `pytest --reuse-db --ds=panoptes.config.settings.test_postgres ...` built from `POSTGRES_*` in `.env`, using the named database directly as the test database so restricted hosts only need access to that database.
- Deployment and drift Celery tasks use a bounded retry policy (`service retry.py`): transient `ConnectorError` failures retry with exponential backoff capped by settings, `ConnectorRateLimitError.retry_after` overrides the delay, each scheduled retry is recorded as an immutable `deployment.retry` audit entry (with attempt, delay, retry_after, error type), non-retryable failures fail immediately, and deployment rows return to `PENDING` while waiting; retry settings are `PANOPTES_DEPLOYMENT_RETRY_MAX_ATTEMPTS` / `_BASE_SECONDS` / `_MAX_SECONDS`.
- Rules Git sync reconciles commits carrying a rule metadata `id`/`version` marker that has no matching `RuleVersion`: missing versions newer than the latest are adopted via `create_rule_version` (audited as `rule.version_reconcile`), while duplicate, out-of-order, and unindexed commits remain annotated. `SyncResult.adopted_commits`/`orphaned_commits` are reported by `panoptes_sync_git`, and the rule detail UI lists orphaned commits with a dedicated commit/diff page (`rules:orphan`); dry-run reports without adopting.
- Remaining hardening: Rules UI test coverage is still being completed (#4); Wiz live-contract verification is tracked in #17; same-target request deduplication is tracked in #20.
- Python target is 3.12+; local `.venv` is Python 3.14. `daphne` is intentionally not installed (`cbor2` has no py3.14 wheel), so `runserver` is WSGI and does not serve WebSockets yet — use an ASGI server before adding Channels consumers.
- Git repo initialized on `main`; `.env`, `.venv`, `db.sqlite3`, `rules_repo/`, `.cache/` are ignored.
- **Git object format is SHA-256** (`git rev-parse --show-object-format` → `sha256`), so commit IDs are 64 hex characters, not 40. Never assume SHA-1 length: `RuleVersion.commit_sha` stores up to 64 chars and metadata accepts 7–64 hex characters.

## Agent workflow
- When spawning subagents or creating git worktrees, keep them inside the project directory under a temporary ignored location (for example `.cache/worktrees/<name>`) and remove them after merging. Do not create worktrees outside the repository.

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
pytest                                   # full suite (SQLite)
pytest tests/test_accounts.py::test_name # single test
pytest --reuse-db --ds=panoptes.config.settings.test_postgres tests/test_rules_concurrency.py  # Postgres locking
ruff check . && ruff format --check .    # lint, then format check
./scripts/build_css.sh                   # rebuild static/css/app.css
```
- **No Node/npm.** Tailwind uses the standalone CLI; `scripts/build_css.sh` downloads the pinned binary to `.cache/`. Re-run it after changing templates/classes. `static/css/app.css` is generated and committed.
- Dev settings: `panoptes.config.settings.dev` (SQLite). Prod: `panoptes.config.settings.prod` (`DATABASE_URL`, PostgreSQL 16+, requires `DJANGO_SECRET_KEY`).
- Admin site at `/admin/`; app login at `/accounts/login/` (roles: `admin`, `engineer`, `viewer`). New users default to `viewer`.
- Implemented: `panoptes_sync_git` (Git → DB; archives rules removed from Git; `--dry-run` previews without writing; refuses dirty trees and reports diverged/failed pulls clearly), `panoptes_check_drift` (queues drift checks), `panoptes_collect_metrics` (queues efficiency collection; `--sync` runs inline), `panoptes_prune_tags` (`--dry-run`) and `panoptes_merge_tags <source> <target>` (also available as audited Tag admin actions).

## Non-obvious backend rules
- **DB portability:** no raw SQLite/Postgres-specific SQL; no `ArrayField`/`pg_trgm`/`Distinct ON` without a SQLite-safe fallback. Use ORM `JSONField`/`UUIDField`/`DateTimeField`, timezone-aware (`USE_TZ=True`).
- **Vendor connectors** (`panoptes/connectors/`) implement `BasePlatformConnector`: `validate_rule`, `deploy_rule`, `set_rule_status`, `fetch_deployed_state`, `fetch_efficiency_metrics`. Return typed results (`ValidationResult`, `DeploymentResult`, `RemoteRuleState`, `RuleMetricPoint`). Register adapters with `@register_connector`; resolve with `get_connector(platform, config=..., client=...)`. Always build payloads via `annotate_rule_version` (enforces a valid `PanoptesMetadata`, rejects placeholder/all-zero commit SHAs, replaces stale or malformed marker text, and verifies exactly one valid metadata marker). It also enforces per-connector payload caps (`max_description_length`, `max_tag_length`, `max_tags`): long descriptions are truncated while never cutting the marker, over-long tags are rejected, and extra tags are dropped with the marker tag retained. Trimming is non-blocking and reported via `PayloadFitReport`/`DeploymentResult` (`description_truncated`, `original_description_length`, `dropped_tags`, `dropped_tag_count`), the `deployment.succeeded` audit entry, and a pre-deploy warning in the rule detail panel (`connector_payload_fit` previews without network calls); severe overflows are surfaced rather than blocking deploys. Wiz Defend caps: 1024-char description, 256-char tags, 50 tags (pending live verification in #17). Wiz Defend reads `PANOPTES_WIZ_*` and supports custom rules plus managed-rule overrides (`fetch_managed_rule`, `update_managed_override` for enabled/generate-issue/scope exclusions, `compare_managed_override` for drift; `RemoteRuleState.kind` distinguishes `managed`/`custom`). The contract is documented in `docs/wiz-defend-contract.md`; `panoptes_verify_wiz_contract` (and the opt-in `PANOPTES_WIZ_LIVE_TESTS=1 pytest tests/test_wiz_live_contract.py`) checks the live GraphQL schema via introspection against `panoptes/connectors/wiz_contract.py` without mutating tenant data.
- **No synchronous vendor calls in request/response cycles** except fast syntax validation (`verifyRule`). Deployments, rollbacks, drift and metric syncs run in Celery; push progress over Django Channels.
- **Deployments:** `DeploymentTarget` maps a platform to one vendor environment and may only override non-secret connector settings (credentials stay in env). Every deploy/rollback/drift/disable request creates a `Deployment` history row; `DeploymentState` tracks the current version/remote id/drift per target. Only one pending/running deployment per rule and target is allowed (`DeploymentConflict` on duplicates, backed by a partial unique constraint). Rollbacks reference the previous deployment and version; history is never deleted. All state changes write immutable `AuditLog` entries. `DeploymentAction.DISABLE` is allowed for archived rules (queued from the archive dialog) and routes through the connector's `set_rule_status(remote_id, enabled=False)`; disabled deployments settle in `DeploymentStatus.DISABLED`.
- **Inject Panoptes metadata** into every pushed rule (description/tags): `[panoptes_id:<uuid> | v<version> | commit:<sha>]` — required for telemetry correlation and drift detection. Use `panoptes.rules.metadata.build_metadata` / `annotate_payload` (tag form: `panoptes:<uuid>:v<version>:<sha>`); never hand-format or duplicate the marker.
- **Immutability:** published `RuleVersion` records never mutate. Create them only via `panoptes.rules.services.create_rule_version` (first version is `0.1.0`, later bumps patch/minor/major); model `save`/`delete` refuse updates and deletes. Version allocation locks the `Rule` row and retries automatic bumps on `unique_rule_semver` collisions; exhausted retries raise `VersionConflict` with a reload message, which the publish/metadata UI displays. Any edit (query, metadata, exceptions) should create a new version + git commit. Versioned metadata (`name`, `description`, `severity`, `tags`) is edited only via `panoptes.rules.repository.update_rule_metadata`, which commits the snapshot and creates a new `RuleVersion`; it shares the publish retry/backoff loop, recomputing the semver against fresh state after concurrent version conflicts. The admin renders versioned metadata and `status` read-only; publish/return-to-draft/archive/restore admin actions route through `set_rule_status`/`archive_rule`/`restore_rule` so every status change is audited. Rollback creates a new deployment/revert commit; never delete history.
- **Archive, never delete:** archived rules use `RuleStatus.ARCHIVED`, are hidden from the default catalog (visible with `?status=archived`), and are read-only until restored. Use `panoptes.rules.services.archive_rule` / `restore_rule` so `rule.archive`/`rule.restore` audit entries are written; restore returns to the status recorded at archive time (falling back to draft). Hard deletion stays blocked by `PROTECT` once versions exist.
- **Tags:** `Rule.tags` (JSON) stays the Git-round-tripped source and is always stored normalized (lowercase, trimmed, deduped, max 64 chars) via `panoptes.rules.tags.normalize_tags`. `Rule.tag_links` is an indexed M2M to `Tag`, resynced by `Rule.save()` and used for catalog filtering; migration `0002` backfills existing rows. Never write tags directly to the M2M. **Supported tag write paths:** `Rule.save()`, `create_rule`/`update_rule_metadata`, and `Rule.objects.update()`/`bulk_update()`/`bulk_create()` (the custom `RuleQuerySet` normalizes and resyncs `tag_links`); use `panoptes.rules.services.sync_rule_tags(rule)` after migrations/scripts that bypass the manager via raw SQL or `_base_manager`. **Maintenance:** `prune_unused_tags(actor=..., dry_run=False)` deletes orphan `Tag` rows (audited as `tag.prune`); `merge_tags(source=..., target=..., actor=...)` relinks rule tags/tag_links to the target and deletes the source (audited as `tag.merge`). Both are exposed as Tag admin actions and `panoptes_prune_tags` (`--dry-run`) / `panoptes_merge_tags <source> <target>` commands. The catalog tag filter is a text input with a JS-populated `<datalist>` backed by the login-protected `rules:tag_search` endpoint (`/rules/tags/?q=`, limited to 20 tags); a `<noscript>` `<select>` remains as the non-JS fallback and `RuleFilterForm` does not preload tag choices.
- **Rule repo layout:** `rules/<platform>/<rule-uuid>/rule.yaml` + `query.<ext>` (only `rule.yaml`/`rule.yml` are metadata). `panoptes_sync_git` skips unchanged files, rejects explicit versions not greater than the latest, and archives rules whose metadata file disappeared from Git (never hard-deletes; rules without a Git `id` are matched by `(platform, name)`, and only rules with a Git commit are considered so DB-only rules are untouched). Archived rules reappearing in Git after an automatic Git-removal archive are restored via `restore_rule` to their pre-archive status (audited as `rule.restore`; the status in `rule.yaml` is ignored on restore); rules manually archived while still present in Git stay archived and are reported in `SyncResult.skipped_archived_statuses` (DB archive wins over `rule.yaml` status). Synced `RuleVersion.author` is resolved from the last git commit author email via unique case-insensitive `User.email` match (fallback `None`, unmapped emails reported in `SyncResult.unmapped_authors`). `SyncResult.archived` lists affected rule IDs and the command reports them. `sync_rules(..., dry_run=True)` / `--dry-run` reports the same outcome lists without writing; pulls require a clean working tree and raise `RuleSyncError` with an actionable message on fetch/checkout/non-fast-forward failures. Git-backed publishes use `panoptes.rules.repository.publish_rule_version` (commit first, then create the DB version with `commit_sha`).
- **Wiz Defend:** supports both custom detection rules and overrides of built-in managed rules (enabled state, issue generation, scope exclusions). Efficiency = correlate triggers with Wiz Issues and their resolution (`RESOLVED` vs `REJECTED`/FP).
- **Security:** all state-changing actions write to an immutable `AuditLog` with user attribution. Credentials only via env (Fernet `PANOPTES_ENCRYPTION_KEY` for any DB-stored connector secrets).

**Dashboard data contract (issue #34):** The dashboard (`panoptes/accounts/dashboard.py::build_dashboard_data`, rendered by `panoptes/accounts/views.py::dashboard`) replaces account-centric widgets (user count, role, audit log) with rule-focused metrics and ECharts visualizations for cross-platform detection-rule coverage. It uses 6 bounded ORM queries (`values()`/`annotate(Count(...))`, `TruncWeek`) regardless of rule count, is SQLite-portable, and passes one payload to the template via `json_script` (`id="dashboard-data"`). KPIs: active rules (non-archived), published, draft, archived; platform coverage (platforms with published rules); deployment coverage (active rules deployed vs not); drift count; versions published in the last 30 days. ECharts charts: rules by platform stacked by status, severity distribution per platform, top 10 tags by active rule count, and weekly publishing activity over the last 12 weeks. Each chart has an aria-label plus a server-rendered `<details>` data table fallback; KPI cards and chart points link to the filtered rule catalog, and zero rules shows an empty state with no chart markup.

**ECharts assets:** ECharts 5.5.0 (Apache-2.0) is vendored locally at `static/js/vendor/echarts.min.js` (from jsDelivr) with `static/js/vendor/ECHARTS-LICENSE.txt`; no CDN and no Node/npm. `static/js/dashboard.js` reads the JSON script block, initializes the four charts with the `dark` theme and the slate palette from `STYLEGUIDE.md`, handles resize, and routes clicks to catalog URLs. Charts degrade to the included tables when JavaScript is unavailable.
- **Tests:** mock vendor HTTP/GraphQL (`respx`/`unittest.mock`); cover success and error paths (rate limits, invalid YARA-L/Rego/CQL, expired OAuth). Use a local `respx` MockRouter (`with respx.mock(...) as router:`) and `router.post`; module-level `respx.post` targets the global router and will not match a local context. For Channels consumers, test with `asgiref.testing.ApplicationCommunicator` and `pytest.mark.django_db(transaction=True)`; do not import `channels.testing`, because it eagerly imports missing `daphne`. **CI** (`.github/workflows/ci.yml`) runs the SQLite suite plus static/migration checks, and a PostgreSQL 16 service job runs `tests/test_rules_concurrency.py`; the Postgres-only test asserts `select_for_update()` serializes concurrent publishes into consecutive semvers without retry backoff, while the SQLite test keeps covering the retry path.

## Frontend rules an agent will otherwise violate
- Dark mode only; every status/severity needs **text + icon**, never color alone.
- **Never** use `window.confirm/alert/prompt`. Use styled `<dialog>` with Esc-close, focus trap, focus return. Confirm before LIVE deploy, rollback, disabling active rules, or overwriting drift.
- HTMX actions must degrade to plain CSRF-protected Django `POST` forms.
- Full palette, shortcut map, and icon vocabulary: see `STYLEGUIDE.md`.

<!-- gitnexus:start -->
# GitNexus — Code Intelligence

This project is indexed by GitNexus as **panoptes** (1182 symbols, 2258 relationships, 81 execution flows).

> Index stale? Run `node .gitnexus/run.cjs analyze --index-only` from the project root — it auto-selects an available runner. No `.gitnexus/run.cjs` yet? Bootstrap with `npx`, `bunx`, or `pnpm dlx` — e.g. `bunx gitnexus@latest analyze` (npm 11 npx crash; #1939).

## Always Do

- **MUST run impact before editing.** Use `impact({target: "symbolName", direction: "upstream"})` or `node .gitnexus/run.cjs impact "symbolName" --direction upstream --repo .`; report callers, processes, and risk. Never substitute grep for graph analysis.
- MUST warn on HIGH/CRITICAL `risk` pre-edit; never use `riskSharedAxes` to waive a HIGH/CRITICAL `risk` warning. Compare File/symbol: MCP File omits axes; Graph-RAG expands File.
- **MUST treat `risk: UNKNOWN` as unresolved, not as low.** An empty caller set is not evidence the symbol is unused — it can also mean the callers are not resolvable by the index (plain-object property access, dynamic dispatch, cross-language calls). `impact` pairs `UNKNOWN` with a `riskNote` saying so. Confirm with a text search before treating the symbol as safe to change or delete; do not proceed on the strength of a zero.
- **MUST use `query({search_query: "concept"})` for concepts/flows, `context({name: "symbolName"})` for a named symbol, or `impact` for blast radius, on read-only callers, dependencies, imports, or execution flow.** Graph first; text search only for empty/`UNKNOWN`/literals.
- For security review, `explain({target: "fileOrSymbol"})` lists taint findings (source→sink flows; needs `analyze --pdg`).

## Never Do

- NEVER edit a function, class, or method before MCP/CLI impact analysis.
- NEVER ignore HIGH or CRITICAL risk warnings from impact analysis, and never read `UNKNOWN` as an all-clear — it means the walk could not answer, which is the one verdict that requires confirming by other means.
- NEVER rename symbols with find-and-replace — use `rename` which understands the call graph.

## Resources

| Resource | Use for |
| --- | --- |
| `gitnexus://repo/panoptes/context` | Codebase overview, check index freshness |
| `gitnexus://repo/panoptes/clusters` | All functional areas |
| `gitnexus://repo/panoptes/processes` | All execution flows |
| `gitnexus://repo/panoptes/process/{name}` | Step-by-step execution trace |

## CLI

| Task | Read this skill file |
| --- | --- |
| Understand architecture / "How does X work?" | `.claude/skills/gitnexus-exploring/SKILL.md` |
| Blast radius / "What breaks if I change X?" | `.claude/skills/gitnexus-impact-analysis/SKILL.md` |
| Trace bugs / "Why is X failing?" | `.claude/skills/gitnexus-debugging/SKILL.md` |
| Rename / extract / split / refactor | `.claude/skills/gitnexus-refactoring/SKILL.md` |
| Tools, resources, schema reference | `.claude/skills/gitnexus-guide/SKILL.md` |
| Index, status, clean, wiki CLI commands | `.claude/skills/gitnexus-cli/SKILL.md` |

<!-- gitnexus:end -->
