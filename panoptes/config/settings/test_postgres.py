"""Local PostgreSQL test settings built from POSTGRES_* (.env or environment).

Usage:
    pytest --ds=panoptes.config.settings.test_postgres tests/test_rules_concurrency.py

CI uses ``DATABASE_URL`` directly instead of this module.
"""

from urllib.parse import quote

from .dev import *  # noqa: F403

_user = quote(env("POSTGRES_USER", default="postgres"), safe="")  # noqa: F405
_password = quote(env("POSTGRES_PASSWORD", default=""), safe="")  # noqa: F405
_host = env("POSTGRES_HOST", default="localhost")  # noqa: F405
_port = env("POSTGRES_PORT", default="5432")  # noqa: F405
_name = env("POSTGRES_TEST_NAME", default="panoptes_test")  # noqa: F405

DATABASES = {
    "default": env.db_url_config(  # noqa: F405
        f"postgresql://{_user}:{_password}@{_host}:{_port}/{_name}"
    )
}
