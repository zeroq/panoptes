from __future__ import annotations

import difflib
from dataclasses import dataclass


@dataclass(frozen=True)
class DiffLine:
    kind: str
    text: str


@dataclass(frozen=True)
class TextDiff:
    old_label: str
    new_label: str
    lines: tuple[DiffLine, ...] = ()

    @property
    def has_changes(self) -> bool:
        return any(line.kind in {"added", "removed"} for line in self.lines)

    @property
    def added_count(self) -> int:
        return sum(1 for line in self.lines if line.kind == "added")

    @property
    def removed_count(self) -> int:
        return sum(1 for line in self.lines if line.kind == "removed")


def _classify(line: str) -> str:
    if line.startswith(("+++", "---")):
        return "meta"
    if line.startswith("@@"):
        return "hunk"
    if line.startswith("+"):
        return "added"
    if line.startswith("-"):
        return "removed"
    return "context"


def build_diff(
    old_body: str | None,
    new_body: str | None,
    *,
    old_label: str = "Current",
    new_label: str = "Draft",
) -> TextDiff:
    old_lines = (old_body or "").splitlines()
    new_lines = (new_body or "").splitlines()
    delta = difflib.unified_diff(
        old_lines,
        new_lines,
        fromfile=old_label,
        tofile=new_label,
        lineterm="",
    )
    return TextDiff(
        old_label=old_label,
        new_label=new_label,
        lines=tuple(DiffLine(kind=_classify(line), text=line) for line in delta),
    )
