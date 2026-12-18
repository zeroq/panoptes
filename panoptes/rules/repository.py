from __future__ import annotations

import json
import posixpath
import subprocess
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml
from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import IntegrityError, OperationalError, models, transaction

from panoptes.accounts.audit import record_audit
from panoptes.accounts.models import AuditLog
from panoptes.rules.models import (
    ExceptionKind,
    Platform,
    Rule,
    RuleStatus,
    RuleVersion,
    Severity,
    VersionBump,
)
from panoptes.rules.services import (
    VERSION_CONFLICT_MESSAGE,
    VERSION_RETRY_ATTEMPTS,
    VERSIONED_METADATA_FIELDS,
    ArchivedRuleError,
    VersionConflict,
    archive_rule,
    conflict_backoff,
    create_rule,
    create_rule_version,
    format_semver,
    is_lock_conflict,
    is_semver_conflict,
    lock_rule,
    parse_semver,
    restore_rule,
    set_rule_status,
)
from panoptes.rules.tags import normalize_tags

PLATFORM_QUERY_EXTENSIONS = {
    Platform.CROWDSTRIKE: "cql",
    Platform.WIZ: "cql",
    Platform.WIZ_DEFEND: "cql",
    Platform.GOOGLE_SECOPS: "yaral",
}
METADATA_FILENAMES = {"rule.yaml", "rule.yml"}


class RuleSyncError(Exception):
    pass


@dataclass(frozen=True)
class RuleSpec:
    path: Path
    name: str
    platform: str
    body: str
    description: str = ""
    severity: str = Severity.MEDIUM
    status: str = RuleStatus.DRAFT
    tags: tuple[str, ...] = ()
    version: str | None = None
    metadata: dict = field(default_factory=dict)
    exceptions: tuple[dict, ...] = ()
    rule_id: str | None = None
    owner: str | None = None
    change_summary: str = ""


@dataclass
class SyncResult:
    created: list[str] = field(default_factory=list)
    updated: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    archived: list[str] = field(default_factory=list)
    skipped_archived_statuses: list[str] = field(default_factory=list)
    unmapped_authors: list[str] = field(default_factory=list)
    adopted_commits: list[str] = field(default_factory=list)
    orphaned_commits: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class GitCommitSnapshot:
    sha: str
    author_email: str
    message: str
    committed_at: str
    path: str
    spec: RuleSpec


ORPHAN_REASON_LABELS = {
    "unindexed": "Commit is not indexed as a rule version",
    "out_of_order": "Commit version is older than the latest indexed version",
    "duplicate": "Duplicate commit for an already indexed version",
    "missing_rule": "Rule is missing from the database",
}


@dataclass(frozen=True)
class OrphanedCommit:
    sha: str
    rule_id: str
    version: str
    path: str
    reason: str
    author_email: str
    message: str
    committed_at: str
    change_summary: str
    body: str
    name: str

    @property
    def short_sha(self) -> str:
        return self.sha[:12]

    @property
    def label(self) -> str:
        return ORPHAN_REASON_LABELS.get(self.reason, self.reason)


@dataclass
class ReconcileResult:
    adopted: list[dict[str, str]] = field(default_factory=list)
    orphaned: list[OrphanedCommit] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def _run_git(repo_path: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-C", str(repo_path), *args],
        check=check,
        capture_output=True,
        text=True,
    )


def _commit_git(repo_path: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(
        [
            "git",
            "-C",
            str(repo_path),
            "-c",
            f"user.name={settings.PANOPTES_GIT_AUTHOR_NAME}",
            "-c",
            f"user.email={settings.PANOPTES_GIT_AUTHOR_EMAIL}",
            *args,
        ],
        check=check,
        capture_output=True,
        text=True,
    )


def ensure_repository(repo_path: Path, *, remote_url: str = "", branch: str = "main") -> Path:
    repo_path = Path(repo_path)
    if (repo_path / ".git").exists():
        return repo_path
    repo_path.parent.mkdir(parents=True, exist_ok=True)
    if remote_url:
        try:
            subprocess.run(
                ["git", "clone", "--branch", branch, remote_url, str(repo_path)],
                check=True,
                capture_output=True,
                text=True,
            )
        except subprocess.CalledProcessError as exc:
            raise RuleSyncError(
                f"Git clone failed for branch {branch}: {_git_error_message(exc)}"
            ) from exc
    else:
        repo_path.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ["git", "init", "-b", branch, str(repo_path)],
            check=True,
            capture_output=True,
            text=True,
        )
    return repo_path


def _git_error_message(exc: subprocess.CalledProcessError) -> str:
    stderr = (exc.stderr or "").strip()
    stdout = (exc.stdout or "").strip()
    return stderr or stdout or f"git exited with status {exc.returncode}"


def pull_repository(repo_path: Path, *, remote_url: str, branch: str) -> None:
    if not remote_url:
        return
    status = _run_git(repo_path, "status", "--porcelain")
    if status.stdout.strip():
        raise RuleSyncError(
            "Git rules repository has uncommitted changes; commit or discard them before syncing"
        )
    remotes = _run_git(repo_path, "remote").stdout.split()
    if "origin" not in remotes:
        _run_git(repo_path, "remote", "add", "origin", remote_url)
    try:
        _run_git(repo_path, "fetch", "origin")
    except subprocess.CalledProcessError as exc:
        raise RuleSyncError(
            f"Git fetch failed for branch {branch}: {_git_error_message(exc)}"
        ) from exc
    try:
        _run_git(repo_path, "checkout", branch)
    except subprocess.CalledProcessError as exc:
        raise RuleSyncError(
            f"Git checkout failed for branch {branch}: {_git_error_message(exc)}"
        ) from exc
    try:
        _run_git(repo_path, "pull", "--ff-only", "origin", branch)
    except subprocess.CalledProcessError as exc:
        raise RuleSyncError(
            f"Git pull failed for branch {branch}: the local and remote histories "
            f"have diverged or the branch cannot be fast-forwarded. Resolve the "
            f"repository manually before syncing. Details: {_git_error_message(exc)}"
        ) from exc


def current_commit_sha(repo_path: Path) -> str:
    result = _run_git(repo_path, "rev-parse", "HEAD", check=False)
    return result.stdout.strip() if result.returncode == 0 else ""


def git_author_email(repo_path: Path, file_path: Path) -> str:
    """Return the git author email for the last commit touching ``file_path``."""
    try:
        relative = Path(file_path).resolve().relative_to(Path(repo_path).resolve())
    except ValueError:
        relative = Path(file_path).name
    result = _run_git(repo_path, "log", "-1", "--format=%ae", "--", str(relative), check=False)
    email = result.stdout.strip() if result.returncode == 0 else ""
    if email:
        return email
    head = _run_git(repo_path, "log", "-1", "--format=%ae", check=False)
    return head.stdout.strip() if head.returncode == 0 else ""


def _resolve_sync_author(email: str):
    if not email:
        return None
    user_model = get_user_model()
    matches = list(user_model.objects.filter(email__iexact=email)[:2])
    return matches[0] if len(matches) == 1 else None


def discover_rule_files(repo_path: Path, rules_subdir: str = "rules") -> list[Path]:
    root = Path(repo_path) / rules_subdir
    if not root.is_dir():
        return []
    return sorted(
        path for path in root.rglob("*") if path.is_file() and path.name in METADATA_FILENAMES
    )


def _load_body(data: dict, path: Path, repo_root: Path) -> str:
    query_file = data.get("query_file")
    if query_file:
        candidate = (path.parent / str(query_file)).resolve()
        if not candidate.is_relative_to(repo_root.resolve()):
            raise RuleSyncError(f"query_file escapes repository: {query_file}")
        if not candidate.is_file():
            raise RuleSyncError(f"query_file not found: {query_file}")
        return candidate.read_text(encoding="utf-8")
    if data.get("query") is not None:
        return str(data["query"])
    siblings = sorted(path.parent.glob("query.*"))
    if len(siblings) == 1:
        return siblings[0].read_text(encoding="utf-8")
    raise RuleSyncError("no query_file, query, or single query.* file found")


def _load_exceptions(data: dict) -> tuple[dict, ...]:
    raw = data.get("exceptions") or []
    if not isinstance(raw, list):
        raise RuleSyncError("exceptions must be a list")
    exceptions = []
    for index, item in enumerate(raw, start=1):
        if not isinstance(item, dict):
            raise RuleSyncError(f"exception #{index} must be a mapping")
        payload = dict(item)
        payload.pop("created_by", None)
        payload.setdefault("kind", ExceptionKind.ALLOWLIST.value)
        try:
            payload["kind"] = ExceptionKind(payload["kind"]).value
        except ValueError as exc:
            raise RuleSyncError(f"exception #{index} has invalid kind") from exc
        if not payload.get("name") or not payload.get("expression"):
            raise RuleSyncError(f"exception #{index} requires name and expression")
        payload.setdefault("metadata", {})
        payload.setdefault("reason", "")
        exceptions.append(payload)
    return tuple(exceptions)


def _parse_rule_spec(
    data: dict,
    path: Path,
    repo_root: Path,
    *,
    body: str | None = None,
) -> RuleSpec:
    name = str(data.get("name") or "").strip()
    platform_raw = str(data.get("platform") or "").strip()
    if not name or not platform_raw:
        raise RuleSyncError("rule metadata requires name and platform")
    try:
        platform = Platform(platform_raw)
    except ValueError as exc:
        raise RuleSyncError(f"unknown platform: {platform_raw}") from exc

    severity_raw = data.get("severity") or Severity.MEDIUM.value
    try:
        severity = Severity(str(severity_raw))
    except ValueError as exc:
        raise RuleSyncError(f"unknown severity: {severity_raw}") from exc

    status_raw = data.get("status") or RuleStatus.DRAFT.value
    try:
        status = RuleStatus(str(status_raw))
    except ValueError as exc:
        raise RuleSyncError(f"unknown status: {status_raw}") from exc

    tags = data.get("tags") or []
    if not isinstance(tags, list):
        raise RuleSyncError("tags must be a list")
    try:
        tags = normalize_tags(tags)
    except ValueError as exc:
        raise RuleSyncError(str(exc)) from exc

    version = data.get("version")
    if version is not None:
        try:
            parse_semver(str(version))
        except ValueError as exc:
            raise RuleSyncError(str(exc)) from exc
        version = str(version)

    metadata = data.get("metadata") or {}
    if not isinstance(metadata, dict):
        raise RuleSyncError("metadata must be a mapping")

    rule_id = data.get("id")
    if rule_id is not None:
        try:
            rule_id = str(uuid.UUID(str(rule_id)))
        except ValueError as exc:
            raise RuleSyncError("id must be a UUID") from exc

    owner = data.get("owner")
    owner = str(owner) if owner else None

    return RuleSpec(
        path=path,
        name=name,
        platform=platform.value,
        body=_load_body(data, path, repo_root) if body is None else body,
        description=str(data.get("description") or ""),
        severity=severity.value,
        status=status.value,
        tags=tuple(tags),
        version=version,
        metadata=metadata,
        exceptions=_load_exceptions(data),
        rule_id=rule_id,
        owner=owner,
        change_summary=str(data.get("change_summary") or ""),
    )


def load_rule_spec(path: Path, repo_root: Path) -> RuleSpec:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise RuleSyncError(f"invalid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise RuleSyncError("rule metadata must be a mapping")
    return _parse_rule_spec(data, path, repo_root)


def _git_show_file(repo_path: Path, sha: str, rel_path: str) -> str | None:
    result = _run_git(repo_path, "show", f"{sha}:{rel_path}", check=False)
    if result.returncode != 0:
        return None
    return result.stdout


def _git_rule_body(repo_path: Path, sha: str, rel_path: str, data: dict) -> str:
    if data.get("query") is not None:
        return str(data["query"])
    rel_dir = posixpath.dirname(rel_path)
    query_file = data.get("query_file")
    if query_file:
        candidate = posixpath.normpath(posixpath.join(rel_dir, str(query_file)))
        if candidate.startswith("../") or candidate == "..":
            raise RuleSyncError(f"query_file escapes repository: {query_file}")
        content = _git_show_file(repo_path, sha, candidate)
        if content is None:
            raise RuleSyncError(f"query_file not found: {query_file}")
        return content
    tree = _run_git(
        repo_path,
        "ls-tree",
        "-r",
        "--name-only",
        sha,
        "--",
        rel_dir,
        check=False,
    )
    if tree.returncode == 0:
        siblings = [
            line
            for line in tree.stdout.splitlines()
            if posixpath.dirname(line) == rel_dir and posixpath.basename(line).startswith("query.")
        ]
        if len(siblings) == 1:
            content = _git_show_file(repo_path, sha, siblings[0])
            if content is not None:
                return content
    raise RuleSyncError("no query_file, query, or single query.* file found")


def _iter_git_rule_snapshots(
    repo_path: Path,
    rules_subdir: str = "rules",
):
    """Yield rule snapshots from commits touching metadata files.

    Each snapshot carries the rule id and version marker from the committed
    ``rule.yaml``/``rule.yml``. Malformed or marker-less commits are skipped.
    """
    if not (repo_path / ".git").exists():
        return
    result = _run_git(
        repo_path,
        "log",
        "--reverse",
        "--no-renames",
        "--format=__PANOPTES_COMMIT__%H%x1f%aI%x1f%ae%x1f%s",
        "--name-only",
        "--",
        rules_subdir,
        check=False,
    )
    if result.returncode != 0:
        return

    commits: list[dict] = []
    pending: dict | None = None
    marker = "__PANOPTES_COMMIT__"
    for raw_line in result.stdout.splitlines():
        line = raw_line.strip()
        if line.startswith(marker):
            if pending is not None:
                commits.append(pending)
            parts = line[len(marker) :].split("\x1f", 3)
            if len(parts) != 4:
                pending = None
                continue
            sha, committed_at, email, subject = parts
            pending = {
                "sha": sha,
                "committed_at": committed_at,
                "email": email,
                "subject": subject,
                "paths": [],
            }
        elif line and pending is not None:
            pending["paths"].append(line)
    if pending is not None:
        commits.append(pending)

    for commit in commits:
        seen_paths: set[str] = set()
        for rel_path in commit["paths"]:
            if rel_path in seen_paths:
                continue
            seen_paths.add(rel_path)
            if Path(rel_path).name not in METADATA_FILENAMES:
                continue
            if not rel_path.startswith(f"{rules_subdir}/"):
                continue
            content = _git_show_file(repo_path, commit["sha"], rel_path)
            if content is None:
                continue
            try:
                data = yaml.safe_load(content) or {}
            except yaml.YAMLError:
                continue
            if not isinstance(data, dict):
                continue
            try:
                body = _git_rule_body(repo_path, commit["sha"], rel_path, data)
                spec = _parse_rule_spec(data, Path(rel_path), repo_path, body=body)
            except (RuleSyncError, ValueError, TypeError):
                continue
            if spec.rule_id is None or spec.version is None:
                continue
            yield GitCommitSnapshot(
                sha=commit["sha"],
                author_email=commit["email"],
                message=commit["subject"],
                committed_at=commit["committed_at"],
                path=rel_path,
                spec=spec,
            )


def _version_for_marker(rule_id: str, version: str) -> RuleVersion | None:
    major, minor, patch = parse_semver(version)
    return RuleVersion.objects.filter(
        rule_id=rule_id,
        major=major,
        minor=minor,
        patch=patch,
    ).first()


def _commit_matches_version(version: RuleVersion, sha: str) -> bool:
    recorded = (version.commit_sha or "").strip().lower()
    candidate = (sha or "").strip().lower()
    if not recorded or not candidate:
        return False
    return candidate == recorded or candidate.startswith(recorded) or recorded.startswith(candidate)


def _orphan_from_snapshot(snapshot: GitCommitSnapshot, reason: str) -> OrphanedCommit:
    spec = snapshot.spec
    return OrphanedCommit(
        sha=snapshot.sha,
        rule_id=str(spec.rule_id),
        version=str(spec.version),
        path=snapshot.path,
        reason=reason,
        author_email=snapshot.author_email,
        message=snapshot.message,
        committed_at=snapshot.committed_at,
        change_summary=spec.change_summary,
        body=spec.body,
        name=spec.name,
    )


def orphaned_commits_for_rule(
    rule: Rule,
    *,
    repo_path: Path | str | None = None,
    rules_subdir: str = "rules",
) -> list[OrphanedCommit]:
    """Return Git commits for a rule that do not match an indexed version."""
    path = Path(repo_path) if repo_path is not None else Path(settings.PANOPTES_RULES_LOCAL_PATH)
    versions = {
        (version.major, version.minor, version.patch): version
        for version in RuleVersion.objects.filter(rule=rule)
    }
    latest_key = max(versions) if versions else None
    orphans: list[OrphanedCommit] = []
    for snapshot in _iter_git_rule_snapshots(path, rules_subdir):
        spec = snapshot.spec
        if str(spec.rule_id) != str(rule.pk):
            continue
        marker = parse_semver(str(spec.version))
        version = versions.get(marker)
        if version is not None:
            if _commit_matches_version(version, snapshot.sha):
                continue
            reason = "duplicate"
        elif latest_key is not None and marker <= latest_key:
            reason = "out_of_order"
        else:
            reason = "unindexed"
        orphans.append(_orphan_from_snapshot(snapshot, reason))
    return list(reversed(orphans))


def get_orphaned_commit(
    rule: Rule,
    sha: str,
    *,
    repo_path: Path | str | None = None,
    rules_subdir: str = "rules",
) -> OrphanedCommit | None:
    candidate = (sha or "").strip().lower()
    if not candidate:
        return None
    for entry in orphaned_commits_for_rule(
        rule,
        repo_path=repo_path,
        rules_subdir=rules_subdir,
    ):
        if entry.sha.lower() == candidate or entry.sha.lower().startswith(candidate):
            return entry
    return None


def reconcile_git_versions(
    *,
    repo_path: Path | str | None = None,
    rules_subdir: str = "rules",
    dry_run: bool = False,
    actor=None,
) -> ReconcileResult:
    """Adopt unindexed commits into RuleVersion rows; annotate the rest.

    Commits are processed oldest-first so consecutive orphaned publishes are
    adopted in semver order. A commit is adopted only when its marker has no
    RuleVersion, the rule exists, and the version is newer than the latest
    indexed version. Duplicate or out-of-order commits remain orphaned and are
    surfaced in the rule history/diff UI instead of being silently rewritten.
    """
    path = Path(repo_path) if repo_path is not None else Path(settings.PANOPTES_RULES_LOCAL_PATH)
    result = ReconcileResult()
    if not (path / ".git").exists():
        return result
    for snapshot in _iter_git_rule_snapshots(path, rules_subdir):
        spec = snapshot.spec
        assert spec.rule_id is not None and spec.version is not None
        try:
            existing = _version_for_marker(spec.rule_id, spec.version)
            if existing is not None:
                if not _commit_matches_version(existing, snapshot.sha):
                    result.orphaned.append(_orphan_from_snapshot(snapshot, "duplicate"))
                continue
            rule = Rule.objects.filter(pk=spec.rule_id).first()
            if rule is None:
                result.orphaned.append(_orphan_from_snapshot(snapshot, "missing_rule"))
                continue
            latest = rule.latest_version
            marker = parse_semver(spec.version)
            if latest is not None and marker <= (latest.major, latest.minor, latest.patch):
                result.orphaned.append(_orphan_from_snapshot(snapshot, "out_of_order"))
                continue
            if dry_run:
                result.orphaned.append(_orphan_from_snapshot(snapshot, "unindexed"))
                continue
            author = _resolve_sync_author(snapshot.author_email)
            version = create_rule_version(
                rule=rule,
                body=spec.body,
                version=spec.version,
                metadata=spec.metadata,
                author=author,
                commit_sha=snapshot.sha,
                change_summary=spec.change_summary or snapshot.message or "Reconciled from Git",
                exceptions=list(spec.exceptions),
            )
            record_audit(
                actor,
                "rule.version_reconcile",
                target=version,
                metadata={
                    "rule_id": str(rule.pk),
                    "version": version.semver,
                    "commit_sha": snapshot.sha,
                    "path": snapshot.path,
                    "author_email": snapshot.author_email,
                    "source": "git_reconcile",
                },
            )
            result.adopted.append(
                {
                    "rule_id": str(rule.pk),
                    "version": version.semver,
                    "commit_sha": snapshot.sha,
                }
            )
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"{snapshot.path} ({snapshot.sha[:12]}): {exc}")
    return result


def _exception_signature(name, kind, expression, reason, metadata) -> tuple:
    return (
        str(name or ""),
        str(kind or ""),
        str(expression or ""),
        str(reason or ""),
        json.dumps(metadata or {}, sort_keys=True, default=str),
    )


def _model_exception_signature(exception) -> tuple:
    return _exception_signature(
        exception.name,
        exception.kind,
        exception.expression,
        exception.reason,
        exception.metadata,
    )


def _spec_exception_signature(exception: dict) -> tuple:
    return _exception_signature(
        exception.get("name"),
        exception.get("kind", ExceptionKind.ALLOWLIST.value),
        exception.get("expression"),
        exception.get("reason"),
        exception.get("metadata"),
    )


def _version_matches(version: RuleVersion, spec: RuleSpec) -> bool:
    if version.body != spec.body:
        return False
    if (version.metadata or {}) != (spec.metadata or {}):
        return False
    existing = sorted(_model_exception_signature(exc) for exc in version.exceptions.all())
    incoming = sorted(_spec_exception_signature(exc) for exc in spec.exceptions)
    return existing == incoming


def _update_rule_fields(rule: Rule, spec: RuleSpec, owner, *, dry_run: bool = False) -> list[str]:
    changed = []
    for field_name, value in (
        ("name", spec.name),
        ("description", spec.description),
        ("severity", spec.severity),
        ("tags", normalize_tags(list(spec.tags))),
    ):
        if getattr(rule, field_name) != value:
            if not dry_run:
                setattr(rule, field_name, value)
            changed.append(field_name)
    if spec.owner is not None and rule.owner_id != getattr(owner, "pk", None):
        if not dry_run:
            rule.owner = owner
        changed.append("owner")
    if changed and not dry_run:
        rule.save(update_fields=[*changed, "updated_at"])
    return changed


def _create_sync_version(rule: Rule, spec: RuleSpec, commit_sha: str, author=None) -> RuleVersion:
    kwargs = {
        "rule": rule,
        "body": spec.body,
        "metadata": spec.metadata,
        "commit_sha": commit_sha,
        "change_summary": spec.change_summary or "Synced from Git",
        "exceptions": list(spec.exceptions),
    }
    if author is not None:
        kwargs["author"] = author
    if spec.version is not None:
        kwargs["version"] = spec.version
    return create_rule_version(**kwargs)


def _archived_by_git_sync(rule: Rule) -> bool:
    entry = (
        AuditLog.objects.filter(
            action="rule.archive",
            target_type=rule._meta.label_lower,
            target_id=str(rule.pk),
        )
        .order_by("-created_at")
        .first()
    )
    return bool(entry and (entry.metadata or {}).get("reason") == "git_sync")


def _apply_spec(
    spec: RuleSpec,
    repo_path: Path,
    commit_sha: str,
    *,
    dry_run: bool = False,
    author=None,
) -> str:
    owner = None
    if spec.owner is not None:
        user_model = get_user_model()
        owner = user_model.objects.filter(username=spec.owner).first()
        if owner is None:
            raise RuleSyncError(f"owner not found: {spec.owner}")

    if spec.rule_id is not None:
        rule = Rule.objects.filter(pk=spec.rule_id).first()
    else:
        rule = (
            Rule.objects.filter(platform=spec.platform, name=spec.name)
            .order_by("created_at")
            .first()
        )

    if rule is None:
        if dry_run:
            return "created"
        rule = create_rule(
            rule_id=spec.rule_id,
            name=spec.name,
            platform=spec.platform,
            severity=spec.severity,
            status=spec.status,
            description=spec.description,
            tags=list(spec.tags),
            owner=owner,
            body=None,
        )
        _create_sync_version(rule, spec, commit_sha, author)
        return "created"

    restored = False
    if rule.status == RuleStatus.ARCHIVED and spec.status != RuleStatus.ARCHIVED:
        # A DB archive wins over the status in rule.yaml. Only a rule that Git
        # sync archived because its file had disappeared may be restored when
        # that file reappears; manual archives are preserved and reported.
        # Restore to the pre-archive status recorded by restore_rule rather
        # than the potentially stale or omitted status in rule.yaml.
        if not _archived_by_git_sync(rule):
            return "skipped_archived_status"
        restored = True
        if not dry_run:
            restore_rule(rule=rule, actor=author)

    changed = _update_rule_fields(rule, spec, owner, dry_run=dry_run)
    status_changed = restored
    if rule.status != spec.status and not restored:
        status_changed = True
        if not dry_run:
            set_rule_status(rule=rule, status=spec.status, actor=None)

    latest = rule.latest_version
    if latest is not None and _version_matches(latest, spec):
        return "updated" if changed or status_changed else "skipped"

    if not dry_run:
        _create_sync_version(rule, spec, commit_sha, author)
    return "updated"


def _record_archived_rules(
    seen_rule_ids: set[str],
    seen_rule_keys: set[tuple[str, str]],
    actor=None,
    *,
    dry_run: bool = False,
) -> list[str]:
    """Archive rules previously synced from Git that no longer have a file.

    Files disappearing from Git never delete history — the rule is archived
    (read-only, hidden from the catalog) so it can be restored if it reappears.
    Rules without a Git ``id`` are matched by ``(platform, name)``. Only rules
    that were ever committed to Git are considered; rules that only exist in the
    database (never published) are left untouched.
    """
    missing = (
        Rule.objects.exclude(status=RuleStatus.ARCHIVED)
        .filter(versions__commit_sha__gt="")
        .distinct()
    )
    if seen_rule_ids:
        missing = missing.exclude(pk__in=seen_rule_ids)
    if seen_rule_keys:
        q = models.Q()
        for platform, name in seen_rule_keys:
            q |= models.Q(platform=platform, name=name)
        missing = missing.exclude(q)

    archived: list[str] = []
    for rule in missing:
        if not dry_run:
            archive_rule(rule=rule, actor=actor, reason="git_sync")
        archived.append(str(rule.pk))
    return archived


def sync_rules(
    *,
    repo_path: Path | str | None = None,
    remote_url: str | None = None,
    branch: str | None = None,
    pull: bool = True,
    rules_subdir: str = "rules",
    dry_run: bool = False,
    actor=None,
) -> SyncResult:
    path = Path(repo_path) if repo_path is not None else Path(settings.PANOPTES_RULES_LOCAL_PATH)
    url = settings.PANOPTES_RULES_GIT_URL if remote_url is None else remote_url
    branch = branch or settings.PANOPTES_RULES_GIT_BRANCH
    ensure_repository(path, remote_url=url or "", branch=branch)
    if pull and url:
        pull_repository(path, remote_url=url, branch=branch)

    result = SyncResult()
    commit_sha = current_commit_sha(path)
    reconciled = reconcile_git_versions(
        repo_path=path,
        rules_subdir=rules_subdir,
        dry_run=dry_run,
        actor=actor,
    )
    result.adopted_commits = [
        f"{entry['rule_id']} v{entry['version']} ({entry['commit_sha']})"
        for entry in reconciled.adopted
    ]
    result.errors.extend(f"git reconcile: {error}" for error in reconciled.errors)
    seen_rule_ids: set[str] = set()
    seen_rule_keys: set[tuple[str, str]] = set()
    for spec_path in discover_rule_files(path, rules_subdir):
        author_email = ""
        author = None
        try:
            spec = load_rule_spec(spec_path, path)
            author_email = git_author_email(path, spec_path)
            author = _resolve_sync_author(author_email)
            outcome = _apply_spec(spec, path, commit_sha, dry_run=dry_run, author=author)
            if spec.rule_id:
                seen_rule_ids.add(str(spec.rule_id))
            else:
                seen_rule_keys.add((str(spec.platform), str(spec.name)))
        except (RuleSyncError, VersionConflict) as exc:
            result.errors.append(f"{spec_path}: {exc}")
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"{spec_path}: {exc}")
        else:
            if outcome == "skipped_archived_status":
                result.skipped_archived_statuses.append(str(spec_path))
            else:
                getattr(result, outcome).append(str(spec_path))
            if (
                outcome in ("created", "updated")
                and author_email
                and author is None
                and author_email not in result.unmapped_authors
            ):
                result.unmapped_authors.append(author_email)

    # A rule that was missing during reconciliation may be created from the
    # current tree by this sync (or would be on a dry run). Its commits are no
    # longer missing-rule orphans, so only report the remaining ones.
    result.orphaned_commits = [
        entry.sha
        for entry in reconciled.orphaned
        if not (entry.reason == "missing_rule" and entry.rule_id in seen_rule_ids)
    ]

    # Rules that no longer exist in Git are archived, never deleted, so history
    # stays intact and they can be restored if the file reappears.
    result.archived = _record_archived_rules(
        seen_rule_ids, seen_rule_keys, actor=actor, dry_run=dry_run
    )
    return result


def _find_rule_metadata_path(repo_path: Path, rule: Rule, rules_subdir: str) -> Path | None:
    candidates = discover_rule_files(repo_path, rules_subdir)
    parsed = []
    for path in candidates:
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError:
            continue
        if isinstance(data, dict):
            parsed.append((path, data))

    for path, data in parsed:
        if str(data.get("id") or "") == str(rule.pk):
            return path
    for path, data in parsed:
        if (
            str(data.get("platform") or "") == str(rule.platform)
            and str(data.get("name") or "") == rule.name
        ):
            return path
    return None


def _serialize_exception(exception: Any) -> dict:
    if isinstance(exception, dict):
        data = dict(exception)
    else:
        data = {
            "kind": exception.kind,
            "name": exception.name,
            "expression": exception.expression,
            "reason": exception.reason,
            "metadata": exception.metadata,
        }
    data.pop("created_by", None)
    data["kind"] = ExceptionKind(data.get("kind", ExceptionKind.ALLOWLIST.value)).value
    return {
        "kind": data["kind"],
        "name": data.get("name", ""),
        "expression": data.get("expression", ""),
        "reason": data.get("reason", ""),
        "metadata": data.get("metadata") or {},
    }


def commit_rule_snapshot(
    *,
    rule: Rule,
    semver: str,
    body: str,
    metadata: dict | None = None,
    exceptions: list[dict] | None = None,
    change_summary: str = "",
    repo_path: Path | str | None = None,
    rules_subdir: str = "rules",
    commit_message: str | None = None,
) -> str:
    path = Path(repo_path) if repo_path is not None else Path(settings.PANOPTES_RULES_LOCAL_PATH)
    path = ensure_repository(
        path,
        remote_url=settings.PANOPTES_RULES_GIT_URL or "",
        branch=settings.PANOPTES_RULES_GIT_BRANCH,
    )
    root = path / rules_subdir
    metadata_path = _find_rule_metadata_path(path, rule, rules_subdir)
    if metadata_path is None:
        metadata_path = root / str(rule.platform) / str(rule.pk) / "rule.yaml"
    rule_dir = metadata_path.parent

    existing = {}
    if metadata_path.exists():
        try:
            existing = yaml.safe_load(metadata_path.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError:
            existing = {}
    if not isinstance(existing, dict):
        existing = {}

    extension = PLATFORM_QUERY_EXTENSIONS.get(rule.platform, "query")
    query_name = str(existing.get("query_file") or f"query.{extension}")
    query_path = rule_dir / query_name

    data = {
        "id": str(rule.pk),
        "name": rule.name,
        "description": rule.description,
        "platform": str(rule.platform),
        "severity": str(rule.severity),
        "status": str(rule.status),
        "tags": list(rule.tags or []),
        "version": semver,
        "query_file": query_path.name,
        "metadata": metadata or {},
        "exceptions": [_serialize_exception(exc) for exc in (exceptions or [])],
        "change_summary": change_summary,
    }

    rule_dir.mkdir(parents=True, exist_ok=True)
    metadata_path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    query_path.write_text(body, encoding="utf-8")

    relative_paths = [
        str(metadata_path.relative_to(path)),
        str(query_path.relative_to(path)),
    ]
    _run_git(path, "add", "--", *relative_paths)
    diff = _run_git(path, "diff", "--cached", "--quiet", check=False)
    if diff.returncode == 0:
        return current_commit_sha(path)

    message = commit_message or f"rule: publish {rule.name} v{semver}"
    _commit_git(path, "commit", "-m", message, "--", *relative_paths)
    return current_commit_sha(path)


def publish_rule_version(
    *,
    rule: Rule,
    body: str,
    bump: str = VersionBump.PATCH,
    version: str | None = None,
    metadata: dict | None = None,
    author=None,
    change_summary: str = "",
    exceptions: list[dict] | None = None,
    repo_path: Path | str | None = None,
    rules_subdir: str = "rules",
    commit_message: str | None = None,
) -> RuleVersion:
    """Commit a snapshot and create its version, serialized per rule.

    The row lock covers version allocation, the Git commit, and the insert so
    concurrent publishes cannot allocate the same semver. Automatic bumps are
    retried against fresh state on backends without row-level locking.
    """
    bump_choice = VersionBump(bump)
    last_error: Exception | None = None
    for _attempt in range(1, VERSION_RETRY_ATTEMPTS + 1):
        try:
            with transaction.atomic():
                locked = lock_rule(rule)
                if locked.status == RuleStatus.ARCHIVED:
                    raise ArchivedRuleError(
                        "Archived rules cannot be published. Restore the rule first."
                    )
                latest = locked.latest_version
                snapshot_metadata = metadata
                if snapshot_metadata is None and latest is not None:
                    snapshot_metadata = dict(latest.metadata or {})
                snapshot_exceptions = exceptions
                if snapshot_exceptions is None and latest is not None:
                    snapshot_exceptions = [
                        _serialize_exception(exception) for exception in latest.exceptions.all()
                    ]

                if version is not None:
                    major, minor, patch = parse_semver(version)
                    if latest is not None and (major, minor, patch) <= (
                        latest.major,
                        latest.minor,
                        latest.patch,
                    ):
                        raise VersionConflict(
                            f"{version} must be greater than current version {latest.semver}"
                        )
                else:
                    major, minor, patch = locked.next_semver(bump_choice)
                semver = format_semver(major, minor, patch)

                commit_sha = commit_rule_snapshot(
                    rule=locked,
                    semver=semver,
                    body=body,
                    metadata=snapshot_metadata,
                    exceptions=snapshot_exceptions,
                    change_summary=change_summary,
                    repo_path=repo_path,
                    rules_subdir=rules_subdir,
                    commit_message=commit_message,
                )
                return create_rule_version(
                    rule=locked,
                    body=body,
                    version=semver,
                    metadata=snapshot_metadata,
                    author=author,
                    commit_sha=commit_sha,
                    change_summary=change_summary,
                    exceptions=snapshot_exceptions,
                )
        except IntegrityError as exc:
            if version is not None or not is_semver_conflict(exc):
                raise
            last_error = exc
        except VersionConflict as exc:
            if version is not None:
                raise
            last_error = exc
        except OperationalError as exc:
            if version is not None or not is_lock_conflict(exc):
                raise
            last_error = exc
            conflict_backoff(_attempt)
    raise VersionConflict(VERSION_CONFLICT_MESSAGE) from last_error


def update_rule_metadata(
    *,
    rule: Rule,
    name: str | None = None,
    description: str | None = None,
    severity: str | None = None,
    tags: list[str] | None = None,
    bump: str = VersionBump.PATCH.value,
    author=None,
    change_summary: str = "",
    repo_path: Path | str | None = None,
    rules_subdir: str = "rules",
    commit_message: str | None = None,
) -> RuleVersion:
    """Update versioned Rule metadata through a new RuleVersion and Git commit.

    Stable identity (`id`, `platform`, `created_by`) and lifecycle fields
    (`status`, `owner`) are intentionally not handled here. Retries automatic
    bumps against fresh state when a concurrent publish or lock conflict occurs.
    """
    bump_choice = VersionBump(bump)
    last_error: Exception | None = None
    for attempt in range(1, VERSION_RETRY_ATTEMPTS + 1):
        try:
            with transaction.atomic():
                locked = lock_rule(rule)
                if locked.status == RuleStatus.ARCHIVED:
                    raise ArchivedRuleError(
                        "Archived rules cannot be edited. Restore the rule first."
                    )
                latest = locked.latest_version
                if latest is None:
                    raise VersionConflict(
                        "Publish an initial rule version before changing its metadata"
                    )

                proposed = {
                    "name": locked.name if name is None else str(name).strip(),
                    "description": (
                        locked.description if description is None else str(description)
                    ),
                    "severity": (locked.severity if severity is None else Severity(severity).value),
                    "tags": normalize_tags(locked.tags if tags is None else tags),
                }
                if not proposed["name"]:
                    raise ValueError("Rule name cannot be empty")
                if len(proposed["name"]) > 200:
                    raise ValueError("Rule name cannot exceed 200 characters")

                changed = [
                    field_name
                    for field_name in VERSIONED_METADATA_FIELDS
                    if getattr(locked, field_name) != proposed[field_name]
                ]
                if not changed:
                    return latest

                previous = {field_name: getattr(locked, field_name) for field_name in changed}
                major, minor, patch = locked.next_semver(bump_choice)
                semver = format_semver(major, minor, patch)
                summary = change_summary or f"Metadata updated: {', '.join(changed)}"

                for field_name in changed:
                    setattr(locked, field_name, proposed[field_name])
                try:
                    commit_sha = commit_rule_snapshot(
                        rule=locked,
                        semver=semver,
                        body=latest.body,
                        metadata=dict(latest.metadata or {}),
                        exceptions=[
                            _serialize_exception(exception) for exception in latest.exceptions.all()
                        ],
                        change_summary=summary,
                        repo_path=repo_path,
                        rules_subdir=rules_subdir,
                        commit_message=commit_message or f"rule: update metadata for {locked.name}",
                    )
                except Exception:
                    for field_name, value in previous.items():
                        setattr(locked, field_name, value)
                    raise

                locked.save(update_fields=[*changed, "updated_at"])
                version = create_rule_version(
                    rule=locked,
                    body=latest.body,
                    version=semver,
                    metadata=dict(latest.metadata or {}),
                    author=author,
                    commit_sha=commit_sha,
                    change_summary=summary,
                    exceptions=[
                        _serialize_exception(exception) for exception in latest.exceptions.all()
                    ],
                )
                record_audit(
                    author,
                    "rule.metadata_update",
                    target=locked,
                    metadata={
                        "version": semver,
                        "changed": changed,
                        "previous": previous,
                        "current": {field_name: proposed[field_name] for field_name in changed},
                    },
                )
                return version
        except IntegrityError as exc:
            if not is_semver_conflict(exc):
                raise
            last_error = exc
        except VersionConflict as exc:
            if str(exc) == "Publish an initial rule version before changing its metadata":
                raise
            last_error = exc
        except OperationalError as exc:
            if not is_lock_conflict(exc):
                raise
            last_error = exc
            conflict_backoff(attempt)
    raise VersionConflict(VERSION_CONFLICT_MESSAGE) from last_error
