"""Opt-in live contract tests for the Wiz Defend connector.

These tests talk to a real Wiz tenant and are skipped unless explicitly enabled:

    PANOPTES_WIZ_LIVE_TESTS=1 pytest tests/test_wiz_live_contract.py

They are read-only (OAuth + GraphQL introspection, plus an optional read-only
lookup when ``PANOPTES_WIZ_LIVE_RULE_ID`` is set). Never run mutation checks
against production without following the manual drill in
``docs/wiz-defend-contract.md``.
"""

import os

import pytest

from panoptes.connectors import WizDefendConfig, get_connector
from panoptes.rules.models import Platform

LIVE_ENABLED = os.environ.get("PANOPTES_WIZ_LIVE_TESTS", "").lower() in {
    "1",
    "true",
    "yes",
}

pytestmark = pytest.mark.skipif(
    not LIVE_ENABLED,
    reason="Set PANOPTES_WIZ_LIVE_TESTS=1 to run live Wiz Defend contract checks",
)


def _live_connector():
    config = WizDefendConfig.from_settings()
    if not all(
        (
            config.client_id,
            config.client_secret,
            config.api_url,
            config.auth_url,
        )
    ):
        pytest.skip("Wiz credentials/settings are not configured")
    return get_connector(Platform.WIZ_DEFEND)


def test_live_wiz_defend_schema_matches_contract():
    connector = _live_connector()
    try:
        report = connector.verify_contract()
    finally:
        connector.close()

    assert report.ok, "Wiz Defend schema drift:\n" + "\n".join(report.issues)


def test_live_wiz_defend_readonly_fetch_when_rule_id_provided():
    remote_id = os.environ.get("PANOPTES_WIZ_LIVE_RULE_ID", "").strip()
    if not remote_id:
        pytest.skip("Set PANOPTES_WIZ_LIVE_RULE_ID to check a live rule read")
    connector = _live_connector()
    try:
        state = connector.fetch_deployed_state(remote_id)
    finally:
        connector.close()

    assert state.remote_id == remote_id
    assert state.platform == Platform.WIZ_DEFEND
