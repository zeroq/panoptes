from django.contrib import admin

from panoptes.telemetry.models import RuleMetricSample


@admin.register(RuleMetricSample)
class RuleMetricSampleAdmin(admin.ModelAdmin):
    list_display = (
        "rule",
        "target",
        "timestamp",
        "triggers",
        "true_positive_rate",
        "false_positive_rate",
        "actionable_rate",
    )
    list_filter = ("target__platform", "target__environment", "timestamp")
    search_fields = ("rule__name", "target__name")
    date_hierarchy = "timestamp"
    readonly_fields = [field.name for field in RuleMetricSample._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
