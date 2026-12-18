from django.contrib import admin, messages
from django.template.response import TemplateResponse

from panoptes.rules.models import Rule, RuleException, RuleStatus, RuleVersion, Tag
from panoptes.rules.services import (
    archive_rule,
    merge_tags,
    prune_unused_tags,
    restore_rule,
    set_rule_status,
)


@admin.register(Tag)
class TagAdmin(admin.ModelAdmin):
    list_display = ("name", "rule_count", "created_at")
    search_fields = ("name",)
    readonly_fields = ("id", "created_at")
    actions = ("prune_unused", "merge_tags")

    @admin.display(description="Rules")
    def rule_count(self, obj):
        return obj.rules.count()

    @admin.action(description="Prune tags with no linked rules")
    def prune_unused(self, request, queryset):
        names = prune_unused_tags(actor=request.user)
        if names:
            self.message_user(
                request,
                f"Pruned {len(names)} unused tag(s): {', '.join(names)}.",
                messages.SUCCESS,
            )
        else:
            self.message_user(request, "No unused tags found.", messages.INFO)

    @admin.action(description="Merge selected tags into another tag")
    def merge_tags(self, request, queryset):
        target_id = request.POST.get("target_tag")
        if request.POST.get("apply") == "1" and target_id:
            target = Tag.objects.filter(pk=target_id).first()
            if target is None:
                self.message_user(request, "Choose a valid target tag.", messages.ERROR)
            else:
                merged_sources = []
                for source in queryset.exclude(pk=target.pk):
                    count = merge_tags(source=source, target=target, actor=request.user)
                    merged_sources.append(f"{source.name} ({count} rule(s))")
                if merged_sources:
                    self.message_user(
                        request,
                        f"Merged {', '.join(merged_sources)} into {target.name}.",
                        messages.SUCCESS,
                    )
                else:
                    self.message_user(
                        request,
                        "Select at least one tag other than the target tag to merge.",
                        messages.WARNING,
                    )
            return None
        context = {
            **self.admin_site.each_context(request),
            "opts": self.model._meta,
            "title": "Merge selected tags",
            "selected_tags": queryset,
            "all_tags": Tag.objects.order_by("name"),
            "selected_ids": request.POST.getlist("_selected_action"),
            "action_name": "merge_tags",
        }
        return TemplateResponse(request, "admin/rules/tag/merge_tags.html", context)


@admin.register(Rule)
class RuleAdmin(admin.ModelAdmin):
    list_display = ("name", "platform", "severity", "status", "owner", "updated_at")
    list_filter = ("platform", "severity", "status")
    search_fields = ("name", "description")
    # Versioned metadata is immutable in place: edits must go through
    # panoptes.rules.repository.update_rule_metadata (new RuleVersion + Git commit).
    readonly_fields = (
        "id",
        "name",
        "description",
        "severity",
        "tags",
        "status",
        "created_at",
        "updated_at",
    )
    date_hierarchy = "created_at"
    actions = (
        "publish_selected",
        "return_to_draft_selected",
        "archive_selected",
        "restore_selected",
    )

    @admin.action(description="Publish selected rules")
    def publish_selected(self, request, queryset):
        count = 0
        for rule in queryset.exclude(status__in=(RuleStatus.ARCHIVED, RuleStatus.PUBLISHED)):
            set_rule_status(rule=rule, status=RuleStatus.PUBLISHED, actor=request.user)
            count += 1
        self.message_user(request, f"Published {count} rule(s).")

    @admin.action(description="Return selected rules to draft")
    def return_to_draft_selected(self, request, queryset):
        count = 0
        for rule in queryset.exclude(status__in=(RuleStatus.ARCHIVED, RuleStatus.DRAFT)):
            set_rule_status(rule=rule, status=RuleStatus.DRAFT, actor=request.user)
            count += 1
        self.message_user(request, f"Returned {count} rule(s) to draft.")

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
