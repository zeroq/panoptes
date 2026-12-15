from django.contrib import admin
from django.contrib.auth.admin import UserAdmin

from panoptes.accounts.models import AuditLog, User


@admin.register(User)
class PanoptesUserAdmin(UserAdmin):
    fieldsets = UserAdmin.fieldsets + (("Panoptes", {"fields": ("role",)}),)
    add_fieldsets = UserAdmin.add_fieldsets + (("Panoptes", {"fields": ("role",)}),)
    list_display = ("username", "email", "role", "is_active", "is_staff")
    list_filter = UserAdmin.list_filter + ("role",)


@admin.register(AuditLog)
class AuditLogAdmin(admin.ModelAdmin):
    list_display = ("created_at", "actor", "action", "target_type", "target_id")
    list_filter = ("action", "target_type")
    search_fields = ("action", "target_type", "target_id", "actor__username")
    readonly_fields = [field.name for field in AuditLog._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
