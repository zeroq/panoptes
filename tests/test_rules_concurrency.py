from __future__ import annotations

import threading

import pytest
from django.db import connections

from panoptes.rules.models import Platform, Rule
from panoptes.rules.services import create_rule, create_rule_version

pytestmark = pytest.mark.django_db(transaction=True)


def test_concurrent_publishes_allocate_distinct_versions(engineer_user):
    """Two separate transactions publishing at once must not collide on semver."""
    rule = create_rule(name="Concurrent Rule", platform=Platform.WIZ_DEFEND)
    start = threading.Barrier(2)
    versions: list[str] = []
    errors: list[Exception] = []

    def worker() -> None:
        try:
            local_rule = Rule.objects.get(pk=rule.pk)
            start.wait(timeout=10)
            version = create_rule_version(rule=local_rule, body="process.name = 'curl'")
            versions.append(version.semver)
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)
        finally:
            connections.close_all()

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=15)

    assert errors == []
    assert sorted(versions) == ["0.1.0", "0.1.1"]
    assert rule.versions.values_list("major", "minor", "patch").count() == 2
