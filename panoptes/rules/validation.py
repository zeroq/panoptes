from __future__ import annotations

from dataclasses import dataclass

from panoptes.rules.models import Platform

OPENING = {"(": ")", "[": "]", "{": "}"}
CLOSING = {value: key for key, value in OPENING.items()}
QUOTES = {'"', "'", "`"}


@dataclass(frozen=True)
class ValidationIssue:
    message: str
    line: int | None = None
    level: str = "error"

    @property
    def is_error(self) -> bool:
        return self.level == "error"


@dataclass(frozen=True)
class ValidationResult:
    platform: str
    issues: tuple[ValidationIssue, ...] = ()

    @property
    def errors(self) -> tuple[ValidationIssue, ...]:
        return tuple(issue for issue in self.issues if issue.is_error)

    @property
    def warnings(self) -> tuple[ValidationIssue, ...]:
        return tuple(issue for issue in self.issues if not issue.is_error)

    @property
    def is_valid(self) -> bool:
        return not self.errors

    @property
    def summary(self) -> str:
        if not self.issues:
            return "No structural issues found."
        error_count = len(self.errors)
        warning_count = len(self.warnings)
        parts = []
        if error_count:
            parts.append(f"{error_count} error{'s' if error_count != 1 else ''}")
        if warning_count:
            parts.append(f"{warning_count} warning{'s' if warning_count != 1 else ''}")
        return ", ".join(parts)


def _scan_structure(body: str) -> list[ValidationIssue]:
    issues: list[ValidationIssue] = []
    stack: list[tuple[str, int]] = []
    index = 0
    line = 1
    quote: str | None = None
    quote_line = 1
    in_line_comment = False
    in_block_comment = False
    block_comment_line = 1

    while index < len(body):
        char = body[index]
        next_char = body[index + 1] if index + 1 < len(body) else ""

        if char == "\n":
            line += 1
            in_line_comment = False
            index += 1
            continue

        if in_line_comment:
            index += 1
            continue

        if in_block_comment:
            if char == "*" and next_char == "/":
                in_block_comment = False
                index += 2
                continue
            index += 1
            continue

        if quote is not None:
            if char == "\\":
                index += 2
                continue
            if char == quote:
                quote = None
            index += 1
            continue

        if char in QUOTES:
            quote = char
            quote_line = line
            index += 1
            continue

        if char == "/" and next_char == "/":
            in_line_comment = True
            index += 2
            continue

        if char == "/" and next_char == "*":
            in_block_comment = True
            block_comment_line = line
            index += 2
            continue

        if char in OPENING:
            stack.append((char, line))
        elif char in CLOSING:
            if not stack:
                issues.append(ValidationIssue(f"Unexpected closing {char!r}", line=line))
            else:
                opening, opening_line = stack.pop()
                if OPENING[opening] != char:
                    issues.append(
                        ValidationIssue(
                            f"Closing {char!r} does not match {opening!r} from line {opening_line}",
                            line=line,
                        )
                    )
        index += 1

    if quote is not None:
        issues.append(ValidationIssue("Unterminated string literal", line=quote_line))
    if in_block_comment:
        issues.append(ValidationIssue("Unterminated block comment", line=block_comment_line))
    for opening, opening_line in reversed(stack):
        issues.append(ValidationIssue(f"Unclosed {opening!r}", line=opening_line))
    return issues


def validate_body(platform: str, body: str | None) -> ValidationResult:
    try:
        platform_value = Platform(platform).value
    except ValueError:
        platform_value = str(platform)

    text = body or ""
    if not text.strip():
        return ValidationResult(
            platform=platform_value,
            issues=(ValidationIssue("Rule query cannot be empty", line=1),),
        )

    issues: list[ValidationIssue] = []
    if "\x00" in text:
        issues.append(ValidationIssue("Rule query contains a NUL character"))
    if len(text) > 100_000:
        issues.append(
            ValidationIssue(
                "Rule query is larger than 100 KB",
                level="warning",
            )
        )
    issues.extend(_scan_structure(text))
    return ValidationResult(platform=platform_value, issues=tuple(issues))
