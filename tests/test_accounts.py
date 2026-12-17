import pytest
from django.db import connection
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from panoptes.accounts.models import AuditLog, Role
from panoptes.deployments.models import (
    DeploymentState,
    DeploymentStatus,
    DeploymentTarget,
    TargetEnvironment,
)
from panoptes.rules.models import Platform, RuleStatus, Severity
from panoptes.rules.services import create_rule, create_rule_version


@pytest.mark.django_db
def test_health_endpoint(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


@pytest.mark.django_db
def test_dashboard_requires_login(client):
    response = client.get(reverse("dashboard"))
    assert response.status_code == 302
    assert reverse("accounts:login") in response.url


@pytest.mark.django_db
def test_dashboard_renders_for_authenticated_user(client, viewer_user):
    client.force_login(viewer_user)
    response = client.get(reverse("dashboard"))

    assert response.status_code == 200
    assert b"Detection coverage dashboard" in response.content
    assert b"Active rules" in response.content
    assert b"Published rules" in response.content
    assert b"Platform coverage" in response.content
    assert b"No detection rules yet" in response.content
    assert b"Your role" not in response.content
    assert b"Audit entries" not in response.content
    assert b"Recent activity" not in response.content
    assert response.context["dashboard"]["empty"] is True


@pytest.mark.django_db
def test_dashboard_has_no_account_widgets_for_admin(client, admin_user):
    client.force_login(admin_user)

    response = client.get(reverse("dashboard"))

    assert response.status_code == 200
    assert b"Your role" not in response.content
    assert b"Audit entries" not in response.content
    assert b"Recent activity" not in response.content
    assert b"Manage users" not in response.content
    assert b"View audit log" not in response.content


@pytest.mark.django_db
def test_dashboard_payload_contains_rule_and_deployment_metrics(client, engineer_user):
    published = create_rule(
        name="Published CrowdStrike rule",
        platform=Platform.CROWDSTRIKE,
        severity=Severity.HIGH,
        status=RuleStatus.PUBLISHED,
        tags=["Cloud", "identity"],
        created_by=engineer_user,
    )
    create_rule_version(
        rule=published,
        body="event_simpleName=UserLogonFailed",
        author=engineer_user,
        commit_sha="b" * 40,
    )
    draft = create_rule(
        name="Draft Wiz rule",
        platform=Platform.WIZ,
        severity=Severity.CRITICAL,
        status=RuleStatus.DRAFT,
        tags=["cloud"],
        created_by=engineer_user,
    )
    create_rule(
        name="Archived Wiz Defend rule",
        platform=Platform.WIZ_DEFEND,
        severity=Severity.LOW,
        status=RuleStatus.ARCHIVED,
        created_by=engineer_user,
    )
    target = DeploymentTarget.objects.create(
        platform=Platform.CROWDSTRIKE,
        name="CrowdStrike Production",
        environment=TargetEnvironment.PRODUCTION,
    )
    DeploymentState.objects.create(
        rule=published,
        target=target,
        status=DeploymentStatus.DRIFTED,
        remote_id="remote-1",
        drift={"detected": True, "differences": [{"field": "query"}]},
    )
    DeploymentState.objects.create(
        rule=draft,
        target=target,
        status=DeploymentStatus.PENDING,
        remote_id="",
    )

    client.force_login(engineer_user)
    response = client.get(reverse("dashboard"))
    payload = response.context["dashboard"]

    assert response.status_code == 200
    assert payload["empty"] is False
    assert payload["kpis"] == {
        "total_rules": 3,
        "active_rules": 2,
        "published_rules": 1,
        "draft_rules": 1,
        "archived_rules": 1,
        "platforms_with_published": 1,
        "platforms_total": 4,
        "deployed_rules": 1,
        "not_deployed_rules": 1,
        "drift_count": 1,
        "versions_last_30_days": 1,
        "active_url": reverse("rules:list"),
        "published_url": f"{reverse('rules:list')}?status=published",
        "draft_url": f"{reverse('rules:list')}?status=draft",
        "archived_url": f"{reverse('rules:list')}?status=archived",
    }
    platforms = {row["platform"]: row for row in payload["platforms"]}
    assert platforms[Platform.CROWDSTRIKE]["published"] == 1
    assert platforms[Platform.WIZ]["draft"] == 1
    assert platforms[Platform.WIZ_DEFEND]["archived"] == 1
    assert platforms[Platform.GOOGLE_SECOPS]["total"] == 0
    severity = {
        (row["platform"], row["severity"]): row["count"] for row in payload["severity_rows"]
    }
    assert severity[(Platform.CROWDSTRIKE, Severity.HIGH)] == 1
    assert severity[(Platform.WIZ, Severity.CRITICAL)] == 1
    assert severity[(Platform.WIZ_DEFEND, Severity.LOW)] == 1
    assert payload["top_tags"] == [
        {"name": "cloud", "count": 2, "url": f"{reverse('rules:list')}?tag=cloud"},
        {"name": "identity", "count": 1, "url": f"{reverse('rules:list')}?tag=identity"},
    ]
    assert payload["targets"][0]["name"] == "CrowdStrike Production"
    assert payload["targets"][0]["deployed"] == 1
    assert payload["targets"][0]["drifted"] == 1
    assert sum(payload["publishing"]["counts"][Platform.CROWDSTRIKE]) == 1
    assert len(payload["publishing"]["weeks"]) == 12
    assert b'id="dashboard-data"' in response.content
    assert b'id="chart-platform-status"' in response.content
    assert b"chart-severity" in response.content
    assert b"chart-top-tags" in response.content
    assert b"chart-publishing" in response.content
    assert b"View data table" in response.content


@pytest.mark.django_db
def test_dashboard_query_count_is_bounded_and_independent_of_rule_count(client, engineer_user):
    client.force_login(engineer_user)
    create_rule(
        name="Single rule",
        platform=Platform.WIZ,
        severity=Severity.MEDIUM,
        status=RuleStatus.PUBLISHED,
        tags=["single"],
    )
    with CaptureQueriesContext(connection) as small:
        client.get(reverse("dashboard"))

    for index in range(8):
        create_rule(
            name=f"Bulk rule {index}",
            platform=Platform.CROWDSTRIKE,
            severity=Severity.LOW,
            status=RuleStatus.DRAFT,
            tags=["bulk", f"tag-{index}"],
        )
    with CaptureQueriesContext(connection) as large:
        client.get(reverse("dashboard"))

    assert len(large) == len(small)
    assert len(large) <= 10


@pytest.mark.django_db
def test_viewer_cannot_list_users(client, viewer_user):
    client.force_login(viewer_user)
    response = client.get(reverse("accounts:user_list"))
    assert response.status_code == 403


@pytest.mark.django_db
def test_engineer_cannot_list_users(client, engineer_user):
    client.force_login(engineer_user)
    response = client.get(reverse("accounts:user_list"))
    assert response.status_code == 403


@pytest.mark.django_db
def test_admin_can_list_users(client, admin_user):
    client.force_login(admin_user)
    response = client.get(reverse("accounts:user_list"))
    assert response.status_code == 200
    assert b"admin" in response.content


@pytest.mark.django_db
def test_admin_can_create_user_and_audit(client, admin_user):
    client.force_login(admin_user)
    response = client.post(
        reverse("accounts:user_create"),
        {
            "username": "new-engineer",
            "first_name": "New",
            "last_name": "Engineer",
            "email": "new@example.com",
            "role": Role.ENGINEER,
            "password1": "Sup3r-secret-pass",
            "password2": "Sup3r-secret-pass",
        },
    )
    assert response.status_code == 302
    user = admin_user.__class__.objects.get(username="new-engineer")
    assert user.role == Role.ENGINEER
    assert AuditLog.objects.filter(action="user.create", target_id=str(user.pk)).exists()


@pytest.mark.django_db
def test_admin_cannot_deactivate_self(client, admin_user):
    client.force_login(admin_user)
    response = client.post(reverse("accounts:user_toggle", args=[admin_user.pk]))
    assert response.status_code == 302
    admin_user.refresh_from_db()
    assert admin_user.is_active is True
    assert not AuditLog.objects.filter(action="user.deactivate").exists()


@pytest.mark.django_db
def test_admin_can_deactivate_other_user(client, admin_user, viewer_user):
    client.force_login(admin_user)
    response = client.post(reverse("accounts:user_toggle", args=[viewer_user.pk]))
    assert response.status_code == 302
    viewer_user.refresh_from_db()
    assert viewer_user.is_active is False
    assert AuditLog.objects.filter(action="user.deactivate", target_id=str(viewer_user.pk)).exists()


@pytest.mark.django_db
def test_login_creates_audit_entry(client, viewer_user):
    response = client.post(
        reverse("accounts:login"),
        {"username": "viewer", "password": "pw-viewer-123"},
    )
    assert response.status_code == 302
    assert AuditLog.objects.filter(action="auth.login").exists()


@pytest.mark.django_db
def test_audit_log_is_immutable(admin_user):
    entry = AuditLog.objects.create(actor=admin_user, action="test.action")
    entry.action = "changed"
    with pytest.raises(ValueError):
        entry.save()
    with pytest.raises(ValueError):
        entry.delete()
