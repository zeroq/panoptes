"""Local PostgreSQL test settings built from POSTGRES_* (.env or environment).

Usage:
    pytest --reuse-db --ds=panoptes.config.settings.test_postgres tests/test_rules_concurrency.py

The named database is used directly as the test database (with ``--reuse-db``)
so restricted hosts only need permission on that one database. CI uses
``DATABASE_URL`` with a normal PostgreSQL service instead of this module.
"""

from urllib.parse import quote

from .dev import *  # noqa: F403

_user = quote(env("POSTGRES_USER", default="postgres"), safe="")  # noqa: F405
_password = quote(env("POSTGRES_PASSWORD", default=""), safe="")  # noqa: F405
_host = env("POSTGRES_HOST", default="localhost")  # noqa: F405
_port = env("POSTGRES_PORT", default="5432")  # noqa: F405
_name = env("POSTGRES_TEST_NAME", default="panoptes_test")  # noqa: F405

_config = env.db_url_config(  # noqa: F405
    f"postgresql://{_user}:{_password}@{_host}:{_port}/{_name}"
)
_config["TEST"] = {"NAME": _name}
DATABASES = {"default": _config}
