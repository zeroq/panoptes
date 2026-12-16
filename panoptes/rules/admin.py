from django.contrib import admin

from panoptes.rules.models import Rule, RuleException, RuleStatus, RuleVersion, Tag
from panoptes.rules.services import archive_rule, restore_rule


@admin.register(Tag)
class TagAdmin(admin.ModelAdmin):
    list_display = ("name", "rule_count", "created_at")
    search_fields = ("name",)
    readonly_fields = ("id", "created_at")

    @admin.display(description="Rules")
    def rule_count(self, obj):
        return obj.rules.count()


@admin.register(Rule)
class RuleAdmin(admin.ModelAdmin):
    list_display = ("name", "platform", "severity", "status", "owner", "updated_at")
    list_filter = ("platform", "severity", "status")
    search_fields = ("name", "description")
    # Versioned metadata is immutable in place: edits must go through
    # panoptes.rules.repository.update_rule_metadata (new RuleVersion + Git commit).
    readonly_fields = ("id", "name", "description", "severity", "tags", "created_at", "updated_at")
    date_hierarchy = "created_at"
    actions = ("archive_selected", "restore_selected")

    @admin.action(description="Archive selected rules")
    def archive_selected(self, request, queryset):
        count = 0
        for rule in queryset:
            if rule.status != RuleStatus.ARCHIVED:
                archive_rule(rule=rule, actor=request.user)
                count += 1
        self.message_user(request, f"Archived {count} rule(s).")

    @admin.action(description="Restore selected rules")
    def restore_selected(self, request, queryset):
        count = 0
        for rule in queryset.filter(status=RuleStatus.ARCHIVED):
            restore_rule(rule=rule, actor=request.user)
            count += 1
        self.message_user(request, f"Restored {count} rule(s).")


@admin.register(RuleVersion)
class RuleVersionAdmin(admin.ModelAdmin):
    list_display = ("rule", "version_label", "author", "created_at", "commit_sha")
    list_filter = ("rule__platform",)
    search_fields = ("rule__name", "change_summary", "commit_sha")
    readonly_fields = [field.name for field in RuleVersion._meta.fields]

    @admin.display(description="Version", ordering="-major")
    def version_label(self, obj):
        return obj.semver

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(RuleException)
class RuleExceptionAdmin(admin.ModelAdmin):
    list_display = ("name", "kind", "rule_version", "created_at")
    list_filter = ("kind",)
    search_fields = ("name", "expression", "rule_version__rule__name")
    readonly_fields = [field.name for field in RuleException._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
