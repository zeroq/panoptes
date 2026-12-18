from copy import deepcopy
from io import StringIO

import httpx
import pytest
import respx
from django.core import mail
from django.core.management import call_command
from django.core.management.base import CommandError
from django.urls import reverse

from panoptes.accounts.models import AuditLog
from panoptes.deployments.contracts import verify_connector_contract
from panoptes.deployments.models import ConnectorContractCheck
from panoptes.deployments.tasks import verify_wiz_contract
from panoptes.rules.models import Platform
from tests.test_connectors import connector_config
from tests.test_wiz_contract import valid_schema

pytestmark = pytest.mark.django_db

AUTH_JSON = {"access_token": "access-token", "expires_in": 3600}


def configure_wiz(settings):
    settings.PANOPTES_WIZ_ENABLED = True
    settings.PANOPTES_WIZ_CLIENT_ID = "client-id"
    settings.PANOPTES_WIZ_CLIENT_SECRET = "client-secret"
    settings.PANOPTES_WIZ_API_URL = connector_config().api_url
    settings.PANOPTES_WIZ_AUTH_URL = connector_config().auth_url
    settings.PANOPTES_WIZ_AUDIENCE = "wiz-api"


def mock_wiz(router, schema):
    router.post(connector_config().auth_url).mock(return_value=httpx.Response(200, json=AUTH_JSON))
    return router.post(connector_config().api_url).mock(
        return_value=httpx.Response(200, json={"data": {"__schema": schema}})
    )


def broken_schema():
    schema = deepcopy(valid_schema())
    schema["queryType"]["fields"] = [
        field for field in schema["queryType"]["fields"] if field["name"] != "detections"
    ]
    return schema


def test_scheduled_task_skips_when_wiz_is_disabled(settings):
    settings.PANOPTES_WIZ_ENABLED = False

    result = verify_wiz_contract.run()

    assert result == {"status": "skipped", "reason": "wiz disabled"}
    assert ConnectorContractCheck.objects.count() == 0


def test_scheduled_task_persists_successful_check(settings):
    configure_wiz(settings)
    with respx.mock(assert_all_called=False) as router:
        mock_wiz(router, valid_schema())
        result = verify_wiz_contract.run()

    check = ConnectorContractCheck.objects.get()
    assert result == {
        "status": "ok",
        "check_id": str(check.pk),
        "issue_count": 0,
    }
    assert check.ok is True
    assert check.platform == Platform.WIZ_DEFEND
    audit = AuditLog.objects.get(action="connector.contract_check")
    assert audit.metadata["ok"] is True


def test_scheduled_task_records_drift_and_alerts(settings):
    configure_wiz(settings)
    settings.EMAIL_BACKEND = "django.core.mail.backends.locmem.EmailBackend"
    settings.PANOPTES_CONTRACT_ALERT_EMAILS = ["security@example.com"]
    webhook_url = "https://alerts.example.com/panoptes"
    settings.PANOPTES_CONTRACT_ALERT_WEBHOOK_URL = webhook_url
    with respx.mock(assert_all_called=False) as router:
        mock_wiz(router, broken_schema())
        webhook = router.post(webhook_url).mock(return_value=httpx.Response(204))
        result = verify_wiz_contract.run()

    check = ConnectorContractCheck.objects.get()
    assert result["status"] == "drift"
    assert check.ok is False
    assert any("detections" in issue for issue in check.issues)
    assert len(mail.outbox) == 1
    assert "contract drift" in mail.outbox[0].subject
    assert "missing operation detections" in mail.outbox[0].body
    assert webhook.called
    assert AuditLog.objects.filter(action="connector.contract_alert").exists()


def test_scheduled_task_records_connector_errors(settings):
    settings.PANOPTES_WIZ_ENABLED = True
    settings.PANOPTES_WIZ_CLIENT_ID = ""
    settings.PANOPTES_WIZ_CLIENT_SECRET = ""

    result = verify_wiz_contract.run()

    check = ConnectorContractCheck.objects.get()
    assert result["status"] == "error"
    assert "Missing Wiz connector settings" in result["error"]
    assert check.ok is False
    assert "PANOPTES_WIZ_CLIENT_ID" in check.error


def test_management_command_persists_check(settings):
    configure_wiz(settings)
    stdout = StringIO()
    with respx.mock(assert_all_called=False) as router:
        mock_wiz(router, valid_schema())
        call_command("panoptes_verify_wiz_contract", stdout=stdout)

    assert "contract verified" in stdout.getvalue()
    check = ConnectorContractCheck.objects.get()
    assert check.ok is True
    assert check.issues == []


def test_management_command_persists_failed_check(settings):
    configure_wiz(settings)
    stderr = StringIO()
    with respx.mock(assert_all_called=False) as router:
        mock_wiz(router, broken_schema())
        with pytest.raises(CommandError, match="contract check failed"):
            call_command("panoptes_verify_wiz_contract", stderr=stderr)

    check = ConnectorContractCheck.objects.get()
    assert check.ok is False
    assert any("detections" in issue for issue in check.issues)


def test_contract_checks_are_immutable():
    check = ConnectorContractCheck.objects.create(platform=Platform.WIZ_DEFEND, ok=True)

    check.ok = False
    with pytest.raises(ValueError, match="immutable"):
        check.save()
    with pytest.raises(ValueError, match="cannot be deleted"):
        check.delete()


def test_verify_connector_contract_can_skip_alerts(settings):
    configure_wiz(settings)
    settings.PANOPTES_CONTRACT_ALERT_EMAILS = ["security@example.com"]
    settings.EMAIL_BACKEND = "django.core.mail.backends.locmem.EmailBackend"
    with respx.mock(assert_all_called=False) as router:
        mock_wiz(router, broken_schema())
        check = verify_connector_contract(notify=False)

    assert check.ok is False
    assert mail.outbox == []


def test_dashboard_surfaces_contract_drift(client, engineer_user):
    ConnectorContractCheck.objects.create(
        platform=Platform.WIZ_DEFEND,
        ok=False,
        issues=["query: missing operation detections"],
    )
    client.force_login(engineer_user)

    response = client.get(reverse("dashboard"))

    content = response.content.decode()
    assert response.status_code == 200
    assert response.context["dashboard"]["contract"]["ok"] is False
    assert "GraphQL contract drift detected" in content
    assert "missing operation detections" in content


def test_dashboard_surfaces_verified_contract(client, engineer_user):
    ConnectorContractCheck.objects.create(platform=Platform.WIZ_DEFEND, ok=True)
    client.force_login(engineer_user)

    response = client.get(reverse("dashboard"))

    content = response.content.decode()
    assert response.status_code == 200
    assert response.context["dashboard"]["contract"]["ok"] is True
    assert "GraphQL contract verified" in content
