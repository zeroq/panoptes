from django.apps import AppConfig


class TelemetryConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "panoptes.telemetry"
    verbose_name = "Telemetry"
