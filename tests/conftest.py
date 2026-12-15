import pytest
from django.contrib.auth import get_user_model

User = get_user_model()


@pytest.fixture
def admin_user(db):
    return User.objects.create_user(username="admin", password="pw-admin-123", role="admin")


@pytest.fixture
def engineer_user(db):
    return User.objects.create_user(
        username="engineer", password="pw-engineer-123", role="engineer"
    )


@pytest.fixture
def viewer_user(db):
    return User.objects.create_user(username="viewer", password="pw-viewer-123", role="viewer")
