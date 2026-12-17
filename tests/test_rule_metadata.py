import pytest

from panoptes.rules.metadata import (
    MetadataError,
    annotate_payload,
    build_metadata,
    inject_description,
    inject_tags,
    make_metadata,
    parse_marker,
    parse_tag,
    strip_marker,
)
from panoptes.rules.models import Platform, Severity
from panoptes.rules.services import create_rule, create_rule_version

pytestmark = pytest.mark.django_db

SHA = "a" * 64


@pytest.fixture
def version(engineer_user):
    rule = create_rule(
        name="Suspicious Login",
        platform=Platform.CROWDSTRIKE,
        severity=Severity.HIGH,
    )
    return create_rule_version(
        rule=rule,
        body="event_simpleName=UserLogonFailed",
        author=engineer_user,
        commit_sha=SHA,
    )


def test_marker_has_exact_format(version):
    metadata = build_metadata(version)

    assert metadata.marker == (f"[panoptes_id:{version.rule_id} | v0.1.0 | commit:{SHA}]")
    assert metadata.tag == f"panoptes:{version.rule_id}:v0.1.0:{SHA}"


def test_commit_sha_is_required(engineer_user):
    rule = create_rule(name="Uncommitted Rule", platform=Platform.WIZ_DEFEND)
    version = create_rule_version(rule=rule, body="query", author=engineer_user)

    with pytest.raises(MetadataError):
        build_metadata(version)


@pytest.mark.parametrize("commit", ["", "abc", "z" * 40, "a" * 65])
def test_invalid_commit_is_rejected(commit):
    with pytest.raises(MetadataError):
        make_metadata(
            rule_id="00000000-0000-0000-0000-000000000000", version="0.1.0", commit_sha=commit
        )


@pytest.mark.parametrize("commit", ["0" * 7, "0" * 40, "0" * 64])
def test_placeholder_commit_is_rejected(commit):
    with pytest.raises(MetadataError, match="placeholder"):
        make_metadata(
            rule_id="00000000-0000-0000-0000-000000000000", version="0.1.0", commit_sha=commit
        )


def test_invalid_version_is_rejected():
    with pytest.raises(MetadataError):
        make_metadata(
            rule_id="00000000-0000-0000-0000-000000000000",
            version="1.2",
            commit_sha=SHA,
        )


def test_parse_marker_round_trip(version):
    metadata = build_metadata(version)

    parsed = parse_marker(f"Detect suspicious logins.\n\n{metadata.marker}")

    assert parsed == metadata


def test_parse_marker_returns_none_without_marker():
    assert parse_marker("No Panoptes metadata here.") is None
    assert parse_marker(None) is None


def test_parse_tag_round_trip(version):
    metadata = build_metadata(version)

    assert parse_tag(metadata.tag) == metadata
    assert parse_tag("not-a-panoptes-tag") is None


def test_strip_marker(version):
    metadata = build_metadata(version)

    assert strip_marker(f"Detect X\n\n{metadata.marker}") == "Detect X"


def test_inject_description_appends_marker(version):
    metadata = build_metadata(version)

    result = inject_description("Detect X", metadata)

    assert result == f"Detect X\n\n{metadata.marker}"


def test_inject_description_replaces_previous_marker(version):
    first = build_metadata(version)
    second = make_metadata(
        rule_id=version.rule_id,
        version="0.2.0",
        commit_sha="b" * 64,
    )

    result = inject_description(inject_description("Detect X", first), second)

    assert result.count("[panoptes_id:") == 1
    assert second.marker in result
    assert first.marker not in result


def test_inject_description_replaces_stale_malformed_marker(version):
    metadata = build_metadata(version)

    result = inject_description("Detect X\n[panoptes_id:broken-marker | v1.0.0]", metadata)

    assert result.count("[panoptes_id:") == 1
    assert result == f"Detect X\n\n{metadata.marker}"


def test_inject_description_handles_empty_description(version):
    metadata = build_metadata(version)

    assert inject_description("", metadata) == metadata.marker
    assert inject_description(None, metadata) == metadata.marker


def test_inject_tags_replaces_previous_panoptes_tag(version):
    metadata = build_metadata(version)

    result = inject_tags(["identity", "panoptes:old-tag"], metadata)

    assert result == ["identity", metadata.tag]


def test_annotate_payload_optional_tags(version):
    metadata = build_metadata(version)

    description_only = annotate_payload(
        rule_version=version,
        description="Detect X",
        tags=["identity"],
    )
    with_tags = annotate_payload(
        rule_version=version,
        description="Detect X",
        tags=["identity"],
        include_tags=True,
    )

    assert description_only.tags == ("identity",)
    assert metadata.tag in with_tags.tags
    assert with_tags.metadata == metadata
    assert parse_marker(with_tags.description) == metadata


@pytest.mark.parametrize(
    "platform",
    [Platform.CROWDSTRIKE, Platform.WIZ_DEFEND, Platform.GOOGLE_SECOPS],
)
def test_annotate_payload_supported_platforms(platform):
    rule = create_rule(name=f"Rule for {platform}", platform=platform)
    version = create_rule_version(rule=rule, body="query", commit_sha=SHA)

    payload = annotate_payload(
        rule_version=version,
        description="Detect X",
        tags=["identity"],
        include_tags=True,
    )

    parsed = parse_marker(payload.description)
    assert parsed == payload.metadata
    assert parsed.version == "0.1.0"
    assert parse_tag(payload.tags[-1]) == payload.metadata
