from django.contrib import admin

from panoptes.deployments.models import (
    ConnectorContractCheck,
    Deployment,
    DeploymentState,
    DeploymentTarget,
)


@admin.register(DeploymentTarget)
class DeploymentTargetAdmin(admin.ModelAdmin):
    list_display = ("name", "platform", "environment", "is_active", "updated_at")
    list_filter = ("platform", "environment", "is_active")
    search_fields = ("name", "slug")
    readonly_fields = ("id", "created_at", "updated_at")
    prepopulated_fields = {"slug": ("name",)}


@admin.register(DeploymentState)
class DeploymentStateAdmin(admin.ModelAdmin):
    list_display = ("rule", "target", "status", "remote_kind", "current_version", "last_checked_at")
    list_filter = ("status", "target__platform", "target__environment")
    search_fields = ("rule__name", "target__name", "remote_id")
    readonly_fields = [field.name for field in DeploymentState._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(Deployment)
class DeploymentAdmin(admin.ModelAdmin):
    list_display = (
        "rule",
        "rule_version",
        "remote_kind",
        "target",
        "action",
        "status",
        "created_at",
    )
    list_filter = ("action", "status", "target__platform", "target__environment")
    search_fields = ("rule__name", "target__name", "remote_id")
    readonly_fields = [field.name for field in Deployment._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(ConnectorContractCheck)
class ConnectorContractCheckAdmin(admin.ModelAdmin):
    list_display = ("platform", "ok", "created_at")
    list_filter = ("platform", "ok")
    readonly_fields = [field.name for field in ConnectorContractCheck._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
