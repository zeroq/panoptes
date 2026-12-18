from __future__ import annotations

import logging

import httpx
from django.conf import settings
from django.core.mail import send_mail

from panoptes.accounts.audit import record_audit
from panoptes.connectors import ConnectorError, get_connector
from panoptes.deployments.models import ConnectorContractCheck
from panoptes.rules.models import Platform

logger = logging.getLogger(__name__)


def _alert_message(check: ConnectorContractCheck) -> str:
    lines = [f"Panoptes detected connector contract drift for {check.platform}."]
    if check.error:
        lines.append(f"Error: {check.error}")
    if check.issues:
        lines.append("Issues:")
        lines.extend(f"- {issue}" for issue in check.issues)
    return "\n".join(lines)


def send_contract_alert(check: ConnectorContractCheck) -> dict[str, str]:
    """Send configured email/webhook alerts; failures are logged, never raised."""
    outcomes: dict[str, str] = {}
    emails = [
        str(email).strip()
        for email in getattr(settings, "PANOPTES_CONTRACT_ALERT_EMAILS", [])
        if str(email).strip()
    ]
    if emails:
        try:
            send_mail(
                f"[Panoptes] {check.get_platform_display()} contract drift",
                _alert_message(check),
                None,
                emails,
                fail_silently=False,
            )
            outcomes["email"] = "sent"
        except Exception:  # noqa: BLE001
            outcomes["email"] = "failed"
            logger.exception("Could not send connector contract alert email")

    webhook_url = getattr(settings, "PANOPTES_CONTRACT_ALERT_WEBHOOK_URL", "")
    if webhook_url:
        payload = {
            "platform": check.platform,
            "ok": check.ok,
            "issues": list(check.issues),
            "error": check.error,
            "check_id": str(check.pk),
            "checked_at": check.created_at.isoformat(),
        }
        try:
            response = httpx.post(webhook_url, json=payload, timeout=5.0)
            response.raise_for_status()
            outcomes["webhook"] = "sent"
        except Exception:  # noqa: BLE001
            outcomes["webhook"] = "failed"
            logger.exception("Could not send connector contract alert webhook", extra=payload)

    if outcomes:
        record_audit(
            None,
            "connector.contract_alert",
            target=check,
            metadata={"platform": check.platform, "channels": outcomes},
        )
    return outcomes


def verify_connector_contract(
    *,
    platform: str = Platform.WIZ_DEFEND,
    notify: bool = True,
) -> ConnectorContractCheck:
    """Run a read-only connector contract check and persist the outcome."""
    connector = None
    try:
        connector = get_connector(platform)
        report = connector.verify_contract()
    except ConnectorError as exc:
        check = ConnectorContractCheck.objects.create(
            platform=platform,
            ok=False,
            error=str(exc),
        )
        record_audit(
            None,
            "connector.contract_check",
            target=check,
            metadata={"platform": platform, "ok": False, "error": str(exc)},
        )
        if notify:
            send_contract_alert(check)
        raise
    finally:
        if connector is not None:
            connector.close()

    issues = list(report.issues)
    check = ConnectorContractCheck.objects.create(
        platform=platform,
        ok=report.ok,
        issues=issues,
    )
    record_audit(
        None,
        "connector.contract_check",
        target=check,
        metadata={
            "platform": platform,
            "ok": report.ok,
            "issue_count": len(issues),
            "issues": issues,
        },
    )
    if not report.ok and notify:
        send_contract_alert(check)
    return check
