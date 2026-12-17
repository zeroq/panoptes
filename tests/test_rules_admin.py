import pytest
from django.contrib import admin
from django.test import RequestFactory
from django.urls import reverse

from panoptes.accounts.models import AuditLog
from panoptes.rules.admin import RuleAdmin
from panoptes.rules.models import Platform, Rule, RuleStatus, Severity
from panoptes.rules.services import archive_rule


@pytest.fixture
def rule(db, engineer_user):
    return Rule.objects.create(
        name="Admin Status Rule",
        platform=Platform.CROWDSTRIKE,
        severity=Severity.HIGH,
        status=RuleStatus.DRAFT,
        owner=engineer_user,
        created_by=engineer_user,
    )


@pytest.fixture
def admin_client(client, admin_user):
    admin_user.is_staff = True
    admin_user.is_superuser = True
    admin_user.save(update_fields=["is_staff", "is_superuser"])
    client.force_login(admin_user)
    return client


@pytest.mark.django_db
def test_rule_admin_status_is_read_only(rule, admin_user):
    model_admin = admin.site._registry[Rule]
    request = RequestFactory().get("/admin/rules/rule/")
    request.user = admin_user

    assert isinstance(model_admin, RuleAdmin)
    assert "status" in model_admin.get_readonly_fields(request, rule)
    assert "status" not in model_admin.get_form(request, rule).base_fields


@pytest.mark.django_db
def test_rule_admin_change_page_does_not_expose_status_input(rule, admin_client):
    response = admin_client.get(reverse("admin:rules_rule_change", args=[rule.pk]))

    assert response.status_code == 200
    assert b'name="status"' not in response.content


@pytest.mark.django_db
def test_rule_admin_publish_and_return_to_draft_actions_audit(rule, admin_client, admin_user):
    response = admin_client.post(
        reverse("admin:rules_rule_changelist"),
        {"action": "publish_selected", "_selected_action": [str(rule.pk)]},
    )

    assert response.status_code == 302
    rule.refresh_from_db()
    assert rule.status == RuleStatus.PUBLISHED
    published_audit = AuditLog.objects.get(action="rule.status_change", target_id=str(rule.pk))
    assert published_audit.actor == admin_user
    assert published_audit.metadata == {"status": RuleStatus.PUBLISHED.value}

    response = admin_client.post(
        reverse("admin:rules_rule_changelist"),
        {"action": "return_to_draft_selected", "_selected_action": [str(rule.pk)]},
    )

    assert response.status_code == 302
    rule.refresh_from_db()
    assert rule.status == RuleStatus.DRAFT
    audits = AuditLog.objects.filter(action="rule.status_change", target_id=str(rule.pk))
    assert audits.count() == 2
    assert {entry.metadata["status"] for entry in audits} == {"published", "draft"}


@pytest.mark.django_db
def test_rule_admin_status_actions_skip_noops_and_archived(rule, admin_client, admin_user):
    archive_rule(rule=rule, actor=admin_user)

    response = admin_client.post(
        reverse("admin:rules_rule_changelist"),
        {"action": "publish_selected", "_selected_action": [str(rule.pk)]},
    )

    assert response.status_code == 302
    rule.refresh_from_db()
    assert rule.status == RuleStatus.ARCHIVED
    assert not AuditLog.objects.filter(action="rule.status_change").exists()

    response = admin_client.post(
        reverse("admin:rules_rule_changelist"),
        {"action": "return_to_draft_selected", "_selected_action": [str(rule.pk)]},
    )

    assert response.status_code == 302
    rule.refresh_from_db()
    assert rule.status == RuleStatus.ARCHIVED
    assert not AuditLog.objects.filter(action="rule.status_change").exists()
