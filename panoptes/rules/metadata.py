from __future__ import annotations

import re
import uuid
from dataclasses import dataclass

from panoptes.rules.models import RuleVersion

SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")
COMMIT_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")
MARKER_RE = re.compile(
    r"\[panoptes_id:(?P<rule_id>[0-9a-fA-F-]{36})\s*\|\s*v(?P<version>\d+\.\d+\.\d+)"
    r"\s*\|\s*commit:(?P<commit>[0-9a-fA-F]{7,64})\]"
)
MARKER_LIKE_RE = re.compile(r"\[panoptes_id:[^\]]*\]")
TAG_RE = re.compile(r"^panoptes:(?P<rule_id>[^:]+):v(?P<version>[^:]+):(?P<commit>[^:]+)$")
TAG_PREFIX = "panoptes:"


class MetadataError(ValueError):
    pass


@dataclass(frozen=True)
class PanoptesMetadata:
    rule_id: uuid.UUID
    version: str
    commit_sha: str

    @property
    def marker(self) -> str:
        return f"[panoptes_id:{self.rule_id} | v{self.version} | commit:{self.commit_sha}]"

    @property
    def tag(self) -> str:
        return f"panoptes:{self.rule_id}:v{self.version}:{self.commit_sha}"

    def __str__(self) -> str:
        return self.marker


@dataclass(frozen=True)
class AnnotatedPayload:
    description: str
    tags: tuple[str, ...]
    metadata: PanoptesMetadata


def make_metadata(*, rule_id, version: str, commit_sha: str) -> PanoptesMetadata:
    try:
        parsed_id = uuid.UUID(str(rule_id))
    except (AttributeError, TypeError, ValueError) as exc:
        raise MetadataError(f"Invalid rule id: {rule_id!r}") from exc

    version = str(version).strip()
    if not SEMVER_RE.fullmatch(version):
        raise MetadataError(f"Invalid semantic version: {version!r}")

    commit = str(commit_sha or "").strip()
    if not COMMIT_RE.fullmatch(commit):
        raise MetadataError(f"Invalid commit sha: {commit!r} (expected 7-64 hex characters)")
    if set(commit) == {"0"}:
        raise MetadataError(f"Invalid commit sha: {commit!r} (placeholder commit)")

    return PanoptesMetadata(
        rule_id=parsed_id,
        version=version,
        commit_sha=commit.lower(),
    )


def build_metadata(rule_version: RuleVersion) -> PanoptesMetadata:
    return make_metadata(
        rule_id=rule_version.rule_id,
        version=rule_version.semver,
        commit_sha=rule_version.commit_sha,
    )


def parse_marker(text: str | None) -> PanoptesMetadata | None:
    match = MARKER_RE.search(text or "")
    if match is None:
        return None
    try:
        return make_metadata(
            rule_id=match.group("rule_id"),
            version=match.group("version"),
            commit_sha=match.group("commit"),
        )
    except MetadataError:
        return None


def parse_tag(tag: str | None) -> PanoptesMetadata | None:
    match = TAG_RE.match(tag or "")
    if match is None:
        return None
    try:
        return make_metadata(
            rule_id=match.group("rule_id"),
            version=match.group("version"),
            commit_sha=match.group("commit"),
        )
    except MetadataError:
        return None


def strip_marker(text: str | None) -> str:
    """Remove any existing marker, including stale or malformed ones."""
    return MARKER_LIKE_RE.sub("", text or "").strip()


def inject_description(description: str | None, metadata: PanoptesMetadata) -> str:
    base = strip_marker(description)
    if not base:
        return metadata.marker
    return f"{base}\n\n{metadata.marker}"


def inject_tags(tags, metadata: PanoptesMetadata) -> list[str]:
    cleaned = [str(tag) for tag in (tags or []) if not str(tag).startswith(TAG_PREFIX)]
    cleaned.append(metadata.tag)
    return cleaned


def annotate_payload(
    *,
    rule_version: RuleVersion,
    description: str | None,
    tags=(),
    include_tags: bool = False,
) -> AnnotatedPayload:
    metadata = build_metadata(rule_version)
    return AnnotatedPayload(
        description=inject_description(description, metadata),
        tags=(
            tuple(inject_tags(list(tags), metadata))
            if include_tags
            else tuple(str(tag) for tag in tags)
        ),
        metadata=metadata,
    )
