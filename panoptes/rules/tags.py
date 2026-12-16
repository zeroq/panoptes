from __future__ import annotations

MAX_TAG_LENGTH = 64


def normalize_tag(value) -> str:
    tag = " ".join(str(value).strip().lower().split())
    if not tag:
        raise ValueError("Tag cannot be empty")
    if len(tag) > MAX_TAG_LENGTH:
        raise ValueError(f"Tag cannot exceed {MAX_TAG_LENGTH} characters")
    return tag


def normalize_tags(tags) -> list[str]:
    if isinstance(tags, str) or not isinstance(tags, (list, tuple)):
        raise ValueError("tags must be a list of strings")
    normalized: list[str] = []
    for tag in tags:
        value = normalize_tag(tag)
        if value not in normalized:
            normalized.append(value)
    return normalized
