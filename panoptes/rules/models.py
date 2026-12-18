from __future__ import annotations

import uuid

from django.conf import settings
from django.db import models, transaction
from django.db.models.expressions import Expression

from panoptes.rules.tags import normalize_tags


class Platform(models.TextChoices):
    CROWDSTRIKE = "crowdstrike", "CrowdStrike"
    WIZ = "wiz", "Wiz"
    WIZ_DEFEND = "wiz_defend", "Wiz Defend"
    GOOGLE_SECOPS = "google_secops", "Google SecOps"


class Severity(models.TextChoices):
    CRITICAL = "critical", "Critical"
    HIGH = "high", "High"
    MEDIUM = "medium", "Medium"
    LOW = "low", "Low"
    INFO = "info", "Info"


class RuleStatus(models.TextChoices):
    DRAFT = "draft", "Draft"
    PUBLISHED = "published", "Published"
    ARCHIVED = "archived", "Archived"


class VersionBump(models.TextChoices):
    PATCH = "patch", "Patch"
    MINOR = "minor", "Minor"
    MAJOR = "major", "Major"


class ExceptionKind(models.TextChoices):
    ALLOWLIST = "allowlist", "Allowlist"
    EXCEPTION = "exception", "Exception"


class Tag(models.Model):
    """Normalized catalog tag; `Rule.tags` stays the Git-round-tripped source."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=64, unique=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["name"]

    def __str__(self) -> str:
        return self.name


def _sync_tag_links_for(rule_pks) -> None:
    for rule in Rule.objects.filter(pk__in=list(rule_pks)):
        rule._sync_tag_links()


class RuleQuerySet(models.QuerySet):
    """QuerySet whose bulk tag writes keep normalized tags and `tag_links` in sync."""

    def update(self, **kwargs):
        has_tags = "tags" in kwargs
        if has_tags and not isinstance(kwargs["tags"], Expression):
            value = kwargs["tags"]
            kwargs["tags"] = normalize_tags([] if value is None else value)
        with transaction.atomic():
            pks = list(self.values_list("pk", flat=True)) if has_tags else []
            updated = super().update(**kwargs)
            if pks:
                _sync_tag_links_for(pks)
        return updated

    def bulk_update(self, objs, fields, batch_size=None):
        objs = list(objs)
        fields = list(fields)
        has_tags = "tags" in fields
        if has_tags:
            for obj in objs:
                obj.tags = normalize_tags(obj.tags or [])
        with transaction.atomic():
            updated = super().bulk_update(objs, fields, batch_size=batch_size)
            if has_tags and objs:
                _sync_tag_links_for(obj.pk for obj in objs)
        return updated

    def bulk_create(self, objs, *args, **kwargs):
        objs = list(objs)
        for obj in objs:
            obj.tags = normalize_tags(obj.tags or [])
        with transaction.atomic():
            created = super().bulk_create(objs, *args, **kwargs)
            if objs:
                _sync_tag_links_for(obj.pk for obj in objs)
        return created


class Rule(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    platform = models.CharField(max_length=32, choices=Platform.choices)
    severity = models.CharField(max_length=16, choices=Severity.choices, default=Severity.MEDIUM)
    status = models.CharField(max_length=16, choices=RuleStatus.choices, default=RuleStatus.DRAFT)
    tags = models.JSONField(default=list, blank=True)
    tag_links = models.ManyToManyField(Tag, related_name="rules", blank=True)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="owned_rules",
    )
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="created_rules",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    objects = RuleQuerySet.as_manager()

    class Meta:
        ordering = ["name"]
        indexes = [
            models.Index(fields=["platform", "severity"]),
            models.Index(fields=["status"]),
        ]

    def __str__(self) -> str:
        return self.name

    def save(self, *args, **kwargs):
        self.tags = normalize_tags(self.tags or [])
        update_fields = kwargs.get("update_fields")
        sync_links = self._state.adding or update_fields is None or "tags" in update_fields
        super().save(*args, **kwargs)
        if sync_links:
            self._sync_tag_links()

    @property
    def latest_version(self) -> RuleVersion | None:
        return self.versions.first()

    @property
    def version(self) -> str | None:
        latest = self.latest_version
        return latest.semver if latest else None

    def next_semver(self, bump: str) -> tuple[int, int, int]:
        bump = VersionBump(bump)
        latest = self.latest_version
        if latest is None:
            return (0, 1, 0)
        if bump == VersionBump.MAJOR:
            return (latest.major + 1, 0, 0)
        if bump == VersionBump.MINOR:
            return (latest.major, latest.minor + 1, 0)
        return (latest.major, latest.minor, latest.patch + 1)

    def _sync_tag_links(self) -> None:
        tags = [Tag.objects.get_or_create(name=name)[0] for name in self.tags]
        self.tag_links.set(tags)


class RuleVersion(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    rule = models.ForeignKey(Rule, on_delete=models.PROTECT, related_name="versions")
    major = models.PositiveIntegerField(default=0)
    minor = models.PositiveIntegerField(default=0)
    patch = models.PositiveIntegerField(default=0)
    body = models.TextField()
    metadata = models.JSONField(default=dict, blank=True)
    commit_sha = models.CharField(max_length=64, blank=True)
    change_summary = models.TextField(blank=True)
    author = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="rule_versions",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-major", "-minor", "-patch", "-created_at"]
        constraints = [
            models.UniqueConstraint(
                fields=["rule", "major", "minor", "patch"],
                name="unique_rule_semver",
            )
        ]

    def __str__(self) -> str:
        return f"{self.rule.name} v{self.semver}"

    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise ValueError("RuleVersion records are immutable")
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise ValueError("RuleVersion records cannot be deleted")

    @property
    def semver(self) -> str:
        return f"{self.major}.{self.minor}.{self.patch}"


class RuleException(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    rule_version = models.ForeignKey(
        RuleVersion, on_delete=models.PROTECT, related_name="exceptions"
    )
    kind = models.CharField(
        max_length=20, choices=ExceptionKind.choices, default=ExceptionKind.ALLOWLIST
    )
    name = models.CharField(max_length=200)
    expression = models.TextField()
    reason = models.TextField(blank=True)
    metadata = models.JSONField(default=dict, blank=True)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="rule_exceptions",
    )
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["name"]
        constraints = [
            models.UniqueConstraint(
                fields=["rule_version", "name"],
                name="unique_version_exception_name",
            )
        ]

    def __str__(self) -> str:
        return f"{self.rule_version} — {self.name}"

    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise ValueError("RuleException records are immutable")
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise ValueError("RuleException records cannot be deleted")
