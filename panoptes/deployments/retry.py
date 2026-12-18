"""Central retry/backoff policy for deployment and drift Celery tasks."""

from __future__ import annotations

from dataclasses import dataclass

from django.conf import settings

from panoptes.connectors.base import ConnectorError, ConnectorRateLimitError


@dataclass(frozen=True)
class RetryDecision:
    retryable: bool
    attempt: int
    max_attempts: int
    delay_seconds: float | None = None
    retry_after: float | None = None

    @property
    def should_retry(self) -> bool:
        return (
            self.retryable and self.delay_seconds is not None and self.attempt < self.max_attempts
        )

    @property
    def exhausted(self) -> bool:
        return self.retryable and self.attempt >= self.max_attempts


def is_retryable(error: BaseException) -> bool:
    return isinstance(error, ConnectorError) and bool(error.retryable)


def classify_failure(error: BaseException, *, attempt: int) -> RetryDecision:
    """Classify a task failure and compute the next retry delay.

    ``attempt`` is the 1-based attempt that just failed. Retryable vendor
    failures are retried until the configured total attempt budget is spent.
    A ``ConnectorRateLimitError.retry_after`` value overrides the exponential
    backoff when present.
    """
    max_attempts = max(1, int(settings.PANOPTES_DEPLOYMENT_RETRY_MAX_ATTEMPTS))
    retryable = is_retryable(error)

    retry_after = None
    if isinstance(error, ConnectorRateLimitError) and error.retry_after is not None:
        try:
            retry_after = max(0.0, float(error.retry_after))
        except (TypeError, ValueError):
            retry_after = None

    if not retryable or attempt >= max_attempts:
        return RetryDecision(
            retryable=retryable,
            attempt=attempt,
            max_attempts=max_attempts,
            delay_seconds=None,
            retry_after=retry_after,
        )

    if retry_after is not None:
        delay = retry_after
    else:
        base = max(0.0, float(settings.PANOPTES_DEPLOYMENT_RETRY_BASE_SECONDS))
        cap = max(base, float(settings.PANOPTES_DEPLOYMENT_RETRY_MAX_SECONDS))
        delay = min(base * (2 ** max(0, attempt - 1)), cap)

    return RetryDecision(
        retryable=True,
        attempt=attempt,
        max_attempts=max_attempts,
        delay_seconds=delay,
        retry_after=retry_after,
    )
