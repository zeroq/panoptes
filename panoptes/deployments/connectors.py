from __future__ import annotations

from dataclasses import replace

from panoptes.connectors import BasePlatformConnector, WizDefendConfig, get_connector
from panoptes.deployments.errors import DeploymentConfigurationError
from panoptes.deployments.models import DeploymentTarget
from panoptes.rules.models import Platform

WIZ_TARGET_OVERRIDES = {"api_url", "auth_url", "audience", "timeout"}


def connector_for_target(target: DeploymentTarget) -> BasePlatformConnector:
    platform = Platform(target.platform)
    if platform == Platform.WIZ_DEFEND:
        config = WizDefendConfig.from_settings()
        overrides = dict(target.connector_config or {})
        invalid = set(overrides) - WIZ_TARGET_OVERRIDES
        if invalid:
            names = ", ".join(sorted(invalid))
            raise DeploymentConfigurationError(
                f"Unsupported Wiz target connector settings: {names}"
            )
        if "timeout" in overrides:
            overrides["timeout"] = float(overrides["timeout"])
        if overrides:
            config = replace(config, **overrides)
        return get_connector(platform, config=config)
    return get_connector(platform)
