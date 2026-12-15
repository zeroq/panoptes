import pytest
from django.urls import reverse

from panoptes.accounts.models import AuditLog, Role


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
    assert b"Welcome back" in response.content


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
