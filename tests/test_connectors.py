import httpx
import pytest

from panoptes.connectors import (
    ConnectorConfigurationError,
    WizDefendConfig,
    WizDefendConnector,
    available_connectors,
    get_connector,
)


def connector_config() -> WizDefendConfig:
    return WizDefendConfig(
        auth_url="https://auth.example.test/oauth/token",
        api_url="https://api.example.test/graphql",
        client_id="client-id",
        client_secret="client-secret",
    )


def test_registry_contains_wiz_defend():
    assert "wiz_defend" in available_connectors()

    connector = get_connector("wiz_defend", config=connector_config(), client=httpx.Client())
    try:
        assert isinstance(connector, WizDefendConnector)
    finally:
        connector.close()


def test_registry_rejects_unknown_platform():
    with pytest.raises(ConnectorConfigurationError):
        get_connector("not-a-platform")


def test_config_from_settings_rejects_missing_credentials(settings):
    settings.PANOPTES_WIZ_ENABLED = True
    settings.PANOPTES_WIZ_CLIENT_ID = ""
    settings.PANOPTES_WIZ_CLIENT_SECRET = ""
    settings.PANOPTES_WIZ_API_URL = ""
    settings.PANOPTES_WIZ_AUTH_URL = ""

    with pytest.raises(ConnectorConfigurationError) as exc_info:
        WizDefendConfig.from_settings()

    assert "PANOPTES_WIZ_CLIENT_ID" in str(exc_info.value)
