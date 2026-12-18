from io import StringIO

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError
from django.urls import reverse

from panoptes.accounts.models import AuditLog
from panoptes.rules.models import Platform, Tag
from panoptes.rules.services import create_rule, merge_tags, prune_unused_tags

pytestmark = pytest.mark.django_db


@pytest.fixture
def admin_client(client, admin_user):
    admin_user.is_staff = True
    admin_user.is_superuser = True
    admin_user.save(update_fields=["is_staff", "is_superuser"])
    client.force_login(admin_user)
    return client


@pytest.fixture
def tagged_rule(engineer_user):
    return create_rule(
        name="Tagged Rule",
        platform=Platform.CROWDSTRIKE,
        tags=["cloud", "cloud-security"],
        created_by=engineer_user,
    )


def test_prune_unused_tags_deletes_orphans_and_audits(engineer_user):
    create_rule(
        name="Kept Rule",
        platform=Platform.CROWDSTRIKE,
        tags=["kept"],
        created_by=engineer_user,
    )
    orphan = Tag.objects.create(name="orphan")

    names = prune_unused_tags(actor=engineer_user)

    assert names == ["orphan"]
    assert not Tag.objects.filter(pk=orphan.pk).exists()
    assert Tag.objects.filter(name="kept").exists()
    audit = AuditLog.objects.get(action="tag.prune")
    assert audit.actor == engineer_user
    assert audit.metadata == {"tags": ["orphan"], "count": 1}


def test_prune_unused_tags_dry_run_writes_nothing(engineer_user):
    Tag.objects.create(name="orphan")

    names = prune_unused_tags(actor=engineer_user, dry_run=True)

    assert names == ["orphan"]
    assert Tag.objects.filter(name="orphan").exists()
    assert not AuditLog.objects.filter(action="tag.prune").exists()


def test_prune_unused_tags_noops_without_audit(engineer_user):
    create_rule(
        name="Kept Rule",
        platform=Platform.CROWDSTRIKE,
        tags=["kept"],
        created_by=engineer_user,
    )
    assert prune_unused_tags(actor=engineer_user) == []
    assert not AuditLog.objects.filter(action="tag.prune").exists()


def test_merge_tags_relinks_rules_and_deletes_source(tagged_rule, engineer_user):
    source = Tag.objects.get(name="cloud")
    target = Tag.objects.get(name="cloud-security")

    merged = merge_tags(source=source, target=target, actor=engineer_user)

    assert merged == 1
    assert not Tag.objects.filter(pk=source.pk).exists()
    tagged_rule.refresh_from_db()
    assert tagged_rule.tags == ["cloud-security"]
    assert list(tagged_rule.tag_links.values_list("name", flat=True)) == ["cloud-security"]
    audit = AuditLog.objects.get(action="tag.merge")
    assert audit.actor == engineer_user
    assert audit.metadata == {
        "source": "cloud",
        "target": "cloud-security",
        "merged_rule_count": 1,
    }


def test_merge_tags_rejects_same_tag():
    tag = Tag.objects.create(name="cloud")
    with pytest.raises(ValueError, match="itself"):
        merge_tags(source=tag, target=tag)


def test_tag_admin_prune_action(admin_client, admin_user):
    orphan = Tag.objects.create(name="orphan")

    response = admin_client.post(
        reverse("admin:rules_tag_changelist"),
        {"action": "prune_unused", "_selected_action": [str(orphan.pk)]},
    )

    assert response.status_code == 302
    assert not Tag.objects.filter(pk=orphan.pk).exists()
    audit = AuditLog.objects.get(action="tag.prune")
    assert audit.actor == admin_user


def test_tag_admin_merge_action_prompts_then_merges(admin_client, admin_user, tagged_rule):
    source = Tag.objects.get(name="cloud")
    target = Tag.objects.get(name="cloud-security")

    prompt = admin_client.post(
        reverse("admin:rules_tag_changelist"),
        {"action": "merge_tags", "_selected_action": [str(source.pk)]},
    )

    assert prompt.status_code == 200
    assert b"Merge selected tags" in prompt.content
    assert target.name.encode() in prompt.content
    assert Tag.objects.filter(pk=source.pk).exists()

    response = admin_client.post(
        reverse("admin:rules_tag_changelist"),
        {
            "action": "merge_tags",
            "apply": "1",
            "target_tag": str(target.pk),
            "_selected_action": [str(source.pk)],
        },
    )

    assert response.status_code == 302
    assert not Tag.objects.filter(pk=source.pk).exists()
    tagged_rule.refresh_from_db()
    assert tagged_rule.tags == ["cloud-security"]
    audit = AuditLog.objects.get(action="tag.merge")
    assert audit.actor == admin_user
    assert audit.metadata["merged_rule_count"] == 1


def test_prune_tags_command(engineer_user):
    Tag.objects.create(name="orphan")
    out = StringIO()

    call_command("panoptes_prune_tags", stdout=out)

    assert "Pruned 1 unused tag(s)." in out.getvalue()
    assert not Tag.objects.filter(name="orphan").exists()


def test_prune_tags_command_dry_run_keeps_tags():
    Tag.objects.create(name="orphan")
    out = StringIO()

    call_command("panoptes_prune_tags", "--dry-run", stdout=out)

    assert "Unused tags (1): orphan" in out.getvalue()
    assert Tag.objects.filter(name="orphan").exists()


def test_merge_tags_command(tagged_rule):
    out = StringIO()

    call_command("panoptes_merge_tags", "cloud", "cloud-security", stdout=out)

    assert "Merged cloud into cloud-security across 1 rule(s)." in out.getvalue()
    tagged_rule.refresh_from_db()
    assert tagged_rule.tags == ["cloud-security"]
    assert not Tag.objects.filter(name="cloud").exists()


def test_merge_tags_command_rejects_unknown_tag():
    Tag.objects.create(name="cloud")
    with pytest.raises(CommandError, match="Target tag not found"):
        call_command("panoptes_merge_tags", "cloud", "missing")
