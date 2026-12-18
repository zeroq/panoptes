# Wiz Defend Connector Contract

This document captures the Wiz Defend GraphQL contract assumed by
`panoptes/connectors/wiz_defend.py` and how to verify it against a live tenant
(issue #17).

> **Status:** The operations, fields, and permissions below reflect the adapter's
> implementation and mocked tests. Run the verification command against your
> tenant before relying on a new tenant/environment; update this document and the
> adapter together if Wiz changes its schema.

## Authentication and least privilege

- OAuth 2.0 client credentials: `POST PANOPTES_WIZ_AUTH_URL` with
  `grant_type=client_credentials`, `client_id`, `client_secret`, and
  `audience=PANOPTES_WIZ_AUDIENCE` (default `wiz-api`).
- Access tokens are cached until 30 seconds before expiry; a `401` on GraphQL
  clears the token and retries once.
- Configure a dedicated Wiz service account scoped to Wiz Defend. It needs:
  - read access to Cloud Event Rules and detections/issues for drift and
    telemetry collection;
  - read/write access to Cloud Event Rules to verify, create, and update rules;
  - no tenant administration, user management, or unrelated product scopes.
- Confirm the exact permission/role names in your tenant during the live
  verification. Do not grant a broad admin role just to make the check pass.
- Credentials come only from environment variables (`PANOPTES_WIZ_*`); never
  commit them.

## Operations used by the adapter

| Operation | Type | Input / arguments | Fields selected |
| --- | --- | --- | --- |
| `verifyCloudEventRule` | mutation | `input: CloudEventRuleInput!` | `valid`, `errors { message path }` |
| `createCloudEventRule` | mutation | `input: CreateCloudEventRuleInput!` | `cloudEventRule { ... }` |
| `updateCloudEventRule` | mutation | `input: UpdateCloudEventRuleInput!` | `cloudEventRule { ... }` |
| `cloudEventRule` | query | `id: ID!` | `id name description enabled query tags sourceType type generateIssue scopeExclusions` |
| `detections` | query | `first`, `after`, `filterBy { ruleId startedAt { after before } }` | `nodes { id startedAt issue { id status } }`, `pageInfo { hasNextPage endCursor }` |

`RuleVersion` bodies are sent as `query`. Rule names, descriptions, severities,
tags, and enabled state are mapped from the Panoptes rule/version.

`set_rule_status` sends an `updateCloudEventRule` input containing only `id` and
`enabled`.

### Input fields

- `CloudEventRuleInput`: `name`, `description`, `severity`, `query`, `tags`,
  `enabled`, `generateIssue`
- `CreateCloudEventRuleInput`: same fields as `CloudEventRuleInput`
- `UpdateCloudEventRuleInput`: `id`, `scopeExclusions`, plus the fields above

### Severity mapping

| Panoptes `Severity` | Wiz value |
| --- | --- |
| `critical` | `CRITICAL` |
| `high` | `HIGH` |
| `medium` | `MEDIUM` |
| `low` | `LOW` |
| `info` | `INFORMATIONAL` |

If the schema exposes the severity input field as an enum, the verifier checks
that all five values exist.

## Panoptes metadata and payload limits

Every outbound description/tag contains the Panoptes marker built by
`panoptes.rules.metadata` and enforced by
`BasePlatformConnector.annotate_rule_version`.

| Limit | Value (Panoptes safety cap) |
| --- | --- |
| Description length | 1024 characters; base text is truncated, marker preserved |
| Tag length | 256 characters; over-long tags are rejected |
| Tag count | 50; extra user tags are dropped, marker tag kept |

These are conservative Panoptes-side caps pending tenant-specific confirmation.
The contract verifier checks schema names/fields, not length limits.

If a vendor's description cap is smaller than the metadata marker, connectors
can opt in with `allow_tags_only_metadata` (Wiz Defend sets this): the
description is truncated without the marker and correlation metadata is carried
only by the `panoptes:<rule>:v<semver>:<sha>` tag. `fetch_deployed_state` and
drift comparison fall back to parsing that tag marker when the description
marker is absent. Other connectors keep the strict rejection by default.

Trimming is reported rather than silent: `_fit_payload_limits` returns a
`PayloadFitReport`, and Wiz `deploy_rule` sets `description_truncated`,
`original_description_length`, and `dropped_tags` (plus `dropped_tag_count`) on
`DeploymentResult` and in its `raw["payload_fit"]` summary. `complete_deployment`
copies these counts into the `deployment.succeeded` audit metadata, and the rule
detail deployment panel shows a warning (computed without network access via
`connector_payload_fit`) when the description will be truncated or tags dropped.
Severe overflows remain non-blocking: the marker is always preserved and the
trim is surfaced to operators instead of refusing the deploy.

## Managed rule overrides

Built-in Wiz rules can be governed without a Panoptes-authored query:

- `RemoteRuleState.kind` is `managed` or `custom` (assumed classification:
  `sourceType` in `WIZ`, `WIZ_DEFEND`, `WIZ_SENSOR`, `MANAGED`, or explicit
  `isManaged: true`; confirm during live verification).
- `RemoteRuleState.generate_issue` and `scope_exclusions` expose the current
  override values. Scope exclusions are normalized to a deduplicated tuple of
  ids/names.
- `fetch_managed_rule(remote_id)` fetches a rule and rejects custom rules with
  `ConnectorResponseError`.
- `update_managed_override(remote_id, enabled=..., generate_issue=...,
  scope_exclusions=...)` sends only the provided fields through
  `updateCloudEventRule` and returns a `DeploymentResult`. Custom rules are
  rejected before the update mutation; at least one field is required.
- `compare_managed_override(remote_state, ...)` in
  `panoptes/deployments/drift.py` compares only the requested override fields
  (plus the managed/custom kind) instead of query/description/tag drift.
- The deployment workflow represents a managed remote rule with
  `DeploymentState.remote_kind="managed"` and a `remote_id`; no local
  `RuleVersion` body is required. Desired `enabled`, `generate_issue`, and
  `scope_exclusions` values are persisted on the state and snapshotted on each
  `Deployment` history row.
- Deploy/rollback tasks call `update_managed_override` for managed rows, and
  drift checks call `compare_managed_override`. Disabled managed overrides
  settle in the `disabled` deployment status. The rule detail panel exposes a
  confirmed edit dialog and a rollback action for the previous override values;
  every request and completion is written to the audit log.

> Managed classification and the `scopeExclusions` field are assumptions until
> verified against a live tenant (#17 / #18). The contract verifier now checks
> both fields on the update input and rule output.

## Telemetry semantics

- Each detection node increments the trigger count for its day bucket.
- `issue.status == "RESOLVED"` counts as resolved / true positive.
- `issue.status == "REJECTED"` counts as rejected / false positive.
- Other or missing statuses still count as triggers only.
- Pagination fetches 500 detections per page and stops after 100 pages to bound
  runaway queries.

## Error handling and rate limits

- `429` responses map to `ConnectorRateLimitError` (retryable). `Retry-After`
  seconds or an HTTP-date `X-RateLimit-Reset` header is parsed into
  `retry_after`.
- `5xx` and transport failures map to `ConnectorTransientError` (retryable).
- `401`/`403` map to `ConnectorAuthenticationError`; other `4xx` and GraphQL
  `errors` map to `ConnectorResponseError`.
- Timeouts use `PANOPTES_WIZ_TIMEOUT_SECONDS` (default 15s).

## Verifying against a live tenant

1. Configure `PANOPTES_WIZ_ENABLED=True`, client credentials, API URL, auth URL,
   and audience in the environment.
2. Run the schema contract check (OAuth + read-only introspection):

   ```bash
   python manage.py panoptes_verify_wiz_contract
   ```

   It exits non-zero and lists every missing operation, input type/field, output
   field, or severity enum value. Every run persists an immutable
   `ConnectorContractCheck` (pass/fail, issues, error) and writes an audit entry.

   Celery beat also runs the read-only check weekly through
   `panoptes.deployments.tasks.verify_wiz_contract`; the dashboard surfaces the
   latest result and lists drift issues. Set
   `PANOPTES_CONTRACT_ALERT_EMAILS` (comma-separated) and/or
   `PANOPTES_CONTRACT_ALERT_WEBHOOK_URL` to receive an alert when drift is
   detected. Alert delivery failures are logged without failing the check.

3. Run the opt-in live pytest suite:

   ```bash
   PANOPTES_WIZ_LIVE_TESTS=1 pytest tests/test_wiz_live_contract.py
   ```

   This runs the same introspection check through the connector. To also check a
   read-only `fetch_deployed_state` round trip, set
   `PANOPTES_WIZ_LIVE_RULE_ID=<cloud event rule id>`.

4. Optional mutation drill (use a non-production tenant or an approved rule;
   the adapter has no delete mutation, so remove the probe rule in Wiz after):
   - create a disabled probe rule with a unique name via `deploy_rule(..., enabled=False)`;
   - run `validate_rule` on the version;
   - update it with `deploy_rule(..., remote_id=..., enabled=False)`;
   - fetch it back with `fetch_deployed_state` and confirm the marker parses;
   - disable/delete it in Wiz and record the result on issue #17.

5. If any check fails, adjust `panoptes/connectors/wiz_defend.py`,
   `panoptes/connectors/wiz_contract.py`, the mocked tests, and this document
   together.

## Offline coverage

`tests/test_wiz_contract.py` exercises the verifier against synthetic
introspection schemas (valid schema, missing operation, missing input field,
missing severity value, missing nested detection field) and tests the management
command with mocked HTTP. `tests/test_connectors_wiz.py` covers OAuth, errors,
rate limits, deployment/validation, drift, metrics, metadata enforcement, and
payload-fit reporting against mocked `respx` responses; `tests/test_deployments.py`
covers audit metadata and the rule-detail trimming warning.
