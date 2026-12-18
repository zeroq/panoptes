from __future__ import annotations

import uuid

from django.conf import settings
from django.db import models
from django.utils.text import slugify

from panoptes.rules.models import Platform, Rule, RuleVersion


class TargetEnvironment(models.TextChoices):
    TEST = "test", "Test"
    PRODUCTION = "production", "Production"


class DeploymentStatus(models.TextChoices):
    PENDING = "pending", "Pending"
    RUNNING = "running", "In progress"
    SYNCED = "synced", "Synced"
    DRIFTED = "drifted", "Drift detected"
    FAILED = "failed", "Failed"
    DISABLED = "disabled", "Disabled"


class DeploymentAction(models.TextChoices):
    DEPLOY = "deploy", "Deploy"
    ROLLBACK = "rollback", "Rollback"
    DRIFT_CHECK = "drift_check", "Drift check"
    DISABLE = "disable", "Disable"


class DeploymentTarget(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    platform = models.CharField(max_length=32, choices=Platform.choices)
    name = models.CharField(max_length=120)
    slug = models.SlugField(max_length=120, blank=True)
    environment = models.CharField(
        max_length=20,
        choices=TargetEnvironment.choices,
        default=TargetEnvironment.PRODUCTION,
    )
    connector_config = models.JSONField(default=dict, blank=True)
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["platform", "environment", "name"]
        constraints = [
            models.UniqueConstraint(
                fields=["platform", "slug"],
                name="unique_target_slug_per_platform",
            )
        ]
        indexes = [
            models.Index(fields=["platform", "is_active"]),
        ]

    def __str__(self) -> str:
        return f"{self.get_platform_display()} · {self.name} ({self.get_environment_display()})"

    def save(self, *args, **kwargs):
        if not self.slug:
            self.slug = slugify(self.name)
        super().save(*args, **kwargs)

    @property
    def is_production(self) -> bool:
        return self.environment == TargetEnvironment.PRODUCTION


class DeploymentState(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    rule = models.ForeignKey(
        Rule,
        on_delete=models.PROTECT,
        related_name="deployment_states",
    )
    target = models.ForeignKey(
        DeploymentTarget,
        on_delete=models.PROTECT,
        related_name="states",
    )
    current_version = models.ForeignKey(
        RuleVersion,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="current_deployment_states",
    )
    status = models.CharField(
        max_length=20,
        choices=DeploymentStatus.choices,
        default=DeploymentStatus.PENDING,
    )
    desired_enabled = models.BooleanField(default=True)
    remote_kind = models.CharField(max_length=20, blank=True)
    desired_generate_issue = models.BooleanField(null=True, blank=True)
    desired_scope_exclusions = models.JSONField(default=list, blank=True)
    remote_id = models.CharField(max_length=200, blank=True)
    remote_state = models.JSONField(default=dict, blank=True)
    drift = models.JSONField(default=dict, blank=True)
    last_error = models.TextField(blank=True)
    last_deployed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="deployment_states",
    )
    last_deployed_at = models.DateTimeField(null=True, blank=True)
    last_checked_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["target__name"]
        constraints = [
            models.UniqueConstraint(
                fields=["rule", "target"],
                name="unique_deployment_state_per_target",
            )
        ]
        indexes = [
            models.Index(fields=["status"]),
            models.Index(fields=["last_checked_at"]),
        ]

    def __str__(self) -> str:
        return f"{self.rule} → {self.target}"

    @property
    def drift_detected(self) -> bool:
        return bool(self.drift.get("detected"))

    @property
    def drift_differences(self):
        return tuple(self.drift.get("differences") or ())


class Deployment(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    rule = models.ForeignKey(
        Rule,
        on_delete=models.PROTECT,
        related_name="deployments",
    )
    rule_version = models.ForeignKey(
        RuleVersion,
        null=True,
        blank=True,
        on_delete=models.PROTECT,
        related_name="deployments",
    )
    target = models.ForeignKey(
        DeploymentTarget,
        on_delete=models.PROTECT,
        related_name="deployments",
    )
    action = models.CharField(max_length=20, choices=DeploymentAction.choices)
    status = models.CharField(
        max_length=20,
        choices=DeploymentStatus.choices,
        default=DeploymentStatus.PENDING,
    )
    enabled = models.BooleanField(default=True)
    remote_kind = models.CharField(max_length=20, blank=True)
    generate_issue = models.BooleanField(null=True, blank=True)
    scope_exclusions = models.JSONField(null=True, blank=True)
    remote_id = models.CharField(max_length=200, blank=True)
    remote_state = models.JSONField(default=dict, blank=True)
    drift = models.JSONField(default=dict, blank=True)
    message = models.TextField(blank=True)
    requested_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="requested_deployments",
    )
    previous_deployment = models.ForeignKey(
        "self",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="next_deployments",
    )
    rollback_of = models.ForeignKey(
        "self",
        null=True,
        blank=True,
        on_delete=models.SET_NULL,
        related_name="rollbacks",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["rule", "target", "-created_at"]),
            models.Index(fields=["status"]),
        ]
        constraints = [
            models.UniqueConstraint(
                fields=["rule", "target"],
                condition=models.Q(status__in=["pending", "running"]),
                name="unique_active_deployment_per_rule_target",
            )
        ]

    def __str__(self) -> str:
        return f"{self.get_action_display()} {self.rule} {self.version_label}"

    @property
    def version_label(self) -> str:
        if self.rule_version_id:
            return f"v{self.rule_version.semver}"
        return "managed override"

    def delete(self, *args, **kwargs):
        raise ValueError("Deployment history cannot be deleted")

    @property
    def is_terminal(self) -> bool:
        return self.status in {
            DeploymentStatus.SYNCED,
            DeploymentStatus.DRIFTED,
            DeploymentStatus.FAILED,
            DeploymentStatus.DISABLED,
        }


class ConnectorContractCheck(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    platform = models.CharField(max_length=32, choices=Platform.choices)
    ok = models.BooleanField(default=False)
    issues = models.JSONField(default=list, blank=True)
    error = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [models.Index(fields=["platform", "-created_at"])]

    def __str__(self) -> str:
        state = "ok" if self.ok else "drift"
        return f"{self.get_platform_display()} contract {state} at {self.created_at:%Y-%m-%d %H:%M}"

    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise ValueError("Connector contract checks are immutable")
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise ValueError("Connector contract checks cannot be deleted")
