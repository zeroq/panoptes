# Rules

This directory holds Git-backed Panoptes detection rules. Import them with the
**Sync from Git** button on `/rules/` or with:

```bash
python manage.py panoptes_sync_git
python manage.py panoptes_sync_git --dry-run  # preview only
```

## Layout

Each rule lives in its own directory:

```text
rules/<platform>/<rule-uuid>/
  rule.yaml
  query.<ext>
```

Supported platforms: `wiz_defend`, `crowdstrike`, `wiz`, `google_secops`.
`rule.yaml` (or `rule.yml`) is the metadata file. The query can be embedded as
`query` in the YAML, named via `query_file`, or stored as the single sibling
`query.*` file.

## Example

```text
rules/wiz_defend/7d6f4a1c-1f6d-4c0b-9e5a-1d5f4a0b9c11/rule.yaml
rules/wiz_defend/7d6f4a1c-1f6d-4c0b-9e5a-1d5f4a0b9c11/query.cql
```

```yaml
id: 7d6f4a1c-1f6d-4c0b-9e5a-1d5f4a0b9c11  # generated on first sync if omitted
name: Suspicious Process
description: Detects curl spawned from a web server
platform: wiz_defend
severity: high
tags: [linux, process]
status: draft
query_file: query.cql
```

`id` is the stable rule UUID; keep it once assigned. Files removed from Git are
archived (not deleted) on the next sync. Rules manually archived in Panoptes stay
archived even while their file remains in Git.
