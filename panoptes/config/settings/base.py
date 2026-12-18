from pathlib import Path

import environ

BASE_DIR = Path(__file__).resolve().parents[3]

env = environ.Env(
    DJANGO_DEBUG=(bool, False),
    DJANGO_ALLOWED_HOSTS=(list, ["localhost", "127.0.0.1"]),
)
environ.Env.read_env(BASE_DIR / ".env")


def _resolve_path(value: str) -> Path:
    path = Path(value)
    return path if path.is_absolute() else BASE_DIR / path


SECRET_KEY = env("DJANGO_SECRET_KEY", default="django-insecure-dev-only-change-me")
DEBUG = env.bool("DJANGO_DEBUG", default=False)
ALLOWED_HOSTS = env.list("DJANGO_ALLOWED_HOSTS", default=["localhost", "127.0.0.1"])

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "channels",
    "ninja",
    "panoptes.accounts",
    "panoptes.rules",
    "panoptes.deployments",
    "panoptes.telemetry",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "panoptes.config.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

WSGI_APPLICATION = "panoptes.config.wsgi.application"
ASGI_APPLICATION = "panoptes.config.asgi.application"

DATABASES = {
    "default": env.db(
        "DATABASE_URL",
        default=f"sqlite:///{BASE_DIR / 'db.sqlite3'}",
    )
}

AUTH_USER_MODEL = "accounts.User"

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

STATIC_URL = "static/"
STATICFILES_DIRS = [BASE_DIR / "static"]
STATIC_ROOT = BASE_DIR / "staticfiles"

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

LOGIN_URL = "accounts:login"
LOGIN_REDIRECT_URL = "dashboard"
LOGOUT_REDIRECT_URL = "accounts:login"

CHANNEL_LAYERS = {
    "default": {"BACKEND": "channels.layers.InMemoryChannelLayer"},
}

CELERY_BROKER_URL = env("CELERY_BROKER_URL", default="redis://localhost:6379/0")
CELERY_RESULT_BACKEND = env("CELERY_RESULT_BACKEND", default="redis://localhost:6379/1")
CELERY_TASK_ALWAYS_EAGER = False
CELERY_BEAT_SCHEDULE = {
    "panoptes-verify-wiz-contract-weekly": {
        "task": "panoptes.deployments.tasks.verify_wiz_contract",
        "schedule": 7 * 24 * 60 * 60,
    },
}

PANOPTES_RULES_GIT_URL = env("PANOPTES_RULES_GIT_URL", default="")
PANOPTES_RULES_GIT_BRANCH = env("PANOPTES_RULES_GIT_BRANCH", default="main")
PANOPTES_RULES_LOCAL_PATH = _resolve_path(env("PANOPTES_RULES_LOCAL_PATH", default="./rules_repo"))
PANOPTES_GIT_AUTHOR_NAME = env("PANOPTES_GIT_AUTHOR_NAME", default="Panoptes Bot")
PANOPTES_GIT_AUTHOR_EMAIL = env("PANOPTES_GIT_AUTHOR_EMAIL", default="panoptes@localhost")

PANOPTES_METRICS_LOOKBACK_DAYS = env.int("PANOPTES_METRICS_LOOKBACK_DAYS", default=30)

# Deployment/drift task retry policy: total attempts includes the first try.
PANOPTES_DEPLOYMENT_RETRY_MAX_ATTEMPTS = env.int(
    "PANOPTES_DEPLOYMENT_RETRY_MAX_ATTEMPTS", default=4
)
PANOPTES_DEPLOYMENT_RETRY_BASE_SECONDS = env.float(
    "PANOPTES_DEPLOYMENT_RETRY_BASE_SECONDS", default=30.0
)
PANOPTES_DEPLOYMENT_RETRY_MAX_SECONDS = env.float(
    "PANOPTES_DEPLOYMENT_RETRY_MAX_SECONDS", default=900.0
)

PANOPTES_WIZ_ENABLED = env.bool("PANOPTES_WIZ_ENABLED", default=False)
PANOPTES_WIZ_CLIENT_ID = env("PANOPTES_WIZ_CLIENT_ID", default="")
PANOPTES_WIZ_CLIENT_SECRET = env("PANOPTES_WIZ_CLIENT_SECRET", default="")
PANOPTES_WIZ_API_URL = env("PANOPTES_WIZ_API_URL", default="")
PANOPTES_WIZ_AUTH_URL = env("PANOPTES_WIZ_AUTH_URL", default="")
PANOPTES_WIZ_AUDIENCE = env("PANOPTES_WIZ_AUDIENCE", default="wiz-api")
PANOPTES_WIZ_TIMEOUT_SECONDS = env.float("PANOPTES_WIZ_TIMEOUT_SECONDS", default=15.0)

PANOPTES_CONTRACT_ALERT_EMAILS = env.list("PANOPTES_CONTRACT_ALERT_EMAILS", default=[])
PANOPTES_CONTRACT_ALERT_WEBHOOK_URL = env("PANOPTES_CONTRACT_ALERT_WEBHOOK_URL", default="")
