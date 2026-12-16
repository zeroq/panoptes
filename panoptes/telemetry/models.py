from __future__ import annotations

import uuid

from django.db import models

from panoptes.deployments.models import DeploymentTarget
from panoptes.rules.models import Rule, RuleVersion


class RuleMetricSample(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    rule = models.ForeignKey(
        Rule,
        on_delete=models.PROTECT,
        related_name="metric_samples",
    )
    rule_version = models.ForeignKey(
        RuleVersion,
        on_delete=models.PROTECT,
        related_name="metric_samples",
    )
    target = models.ForeignKey(
        DeploymentTarget,
        on_delete=models.PROTECT,
        related_name="metric_samples",
    )
    timestamp = models.DateTimeField()
    triggers = models.PositiveIntegerField(default=0)
    true_positives = models.PositiveIntegerField(default=0)
    false_positives = models.PositiveIntegerField(default=0)
    resolved = models.PositiveIntegerField(default=0)
    rejected = models.PositiveIntegerField(default=0)
    raw = models.JSONField(default=dict, blank=True)
    collected_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-timestamp", "rule__name", "target__name"]
        constraints = [
            models.UniqueConstraint(
                fields=["rule", "target", "timestamp"],
                name="unique_rule_target_metric_timestamp",
            )
        ]
        indexes = [
            models.Index(fields=["timestamp"]),
            models.Index(fields=["rule", "-timestamp"]),
        ]

    def __str__(self) -> str:
        return f"{self.rule} metrics {self.timestamp:%Y-%m-%d %H:%M}"

    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise ValueError("Rule metric samples are immutable")
        super().save(*args, **kwargs)

    def delete(self, *args, **kwargs):
        raise ValueError("Rule metric samples cannot be deleted")

    @property
    def actionable(self) -> int:
        return self.resolved + self.rejected

    @property
    def true_positive_rate(self) -> float | None:
        return _rate(self.true_positives, self.triggers)

    @property
    def false_positive_rate(self) -> float | None:
        return _rate(self.false_positives, self.triggers)

    @property
    def actionable_rate(self) -> float | None:
        return _rate(self.actionable, self.triggers)


def _rate(numerator: int, denominator: int) -> float | None:
    if denominator == 0:
        return None
    return numerator / denominator
