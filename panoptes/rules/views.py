from __future__ import annotations

import logging
from datetime import timedelta

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db.models import Count, Prefetch
from django.http import Http404, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST

from panoptes.accounts.audit import record_audit
from panoptes.accounts.models import Role
from panoptes.accounts.rbac import role_required
from panoptes.connectors import (
    ConnectorMetadataError,
    connector_payload_fit,
    connector_supports_managed_rules,
)
from panoptes.deployments import services as deployment_services
from panoptes.deployments.errors import DeploymentError
from panoptes.deployments.models import (
    Deployment,
    DeploymentAction,
    DeploymentState,
    DeploymentStatus,
    DeploymentTarget,
)
from panoptes.deployments.tasks import deploy_rule_deployment
from panoptes.rules.diff import build_diff
from panoptes.rules.forms import (
    PublishRuleForm,
    RuleBodyForm,
    RuleFilterForm,
    RuleMetadataForm,
)
from panoptes.rules.models import Platform, Rule, RuleStatus, RuleVersion, Tag, VersionBump
from panoptes.rules.repository import (
    PLATFORM_QUERY_EXTENSIONS,
    get_orphaned_commit,
    orphaned_commits_for_rule,
    publish_rule_version,
    sync_rules,
    update_rule_metadata,
)
from panoptes.rules.services import (
    ArchivedRuleError,
    VersionConflict,
    archive_rule,
    parse_semver,
    restore_rule,
)
from panoptes.rules.validation import ValidationIssue, ValidationResult, validate_body
from panoptes.telemetry.services import summarize_metric_samples, summarize_rule

METRICS_WINDOW_DAYS = 30
TAG_SEARCH_LIMIT = 20

logger = logging.getLogger(__name__)

QUERY_LANGUAGES = {
    Platform.CROWDSTRIKE: "sql",
    Platform.WIZ: "sql",
    Platform.WIZ_DEFEND: "sql",
    Platform.GOOGLE_SECOPS: "plaintext",
}


def _is_htmx(request) -> bool:
    return request.headers.get("HX-Request") == "true"


def _rule_queryset():
    return Rule.objects.select_related("owner", "created_by").prefetch_related(
        Prefetch(
            "versions",
            queryset=RuleVersion.objects.select_related("author").prefetch_related("exceptions"),
        )
    )


def _get_rule(pk) -> Rule:
    return get_object_or_404(_rule_queryset(), pk=pk)


def _diff_labels(latest: RuleVersion | None, new_label: str = "Draft") -> tuple[str, str]:
    return (f"v{latest.semver}" if latest else "Empty", new_label)


def _metric_context(rule: Rule) -> dict:
    since = timezone.now() - timedelta(days=METRICS_WINDOW_DAYS)
    summary = summarize_rule(rule, since=since)
    rows = []
    if summary.samples:
        target_ids = (
            rule.metric_samples.filter(timestamp__gte=since)
            .values_list("target_id", flat=True)
            .distinct()
        )
        targets = DeploymentTarget.objects.filter(pk__in=target_ids).order_by("environment", "name")
        rows = [
            {
                "target": target,
                "summary": summarize_metric_samples(
                    rule=rule,
                    target=target,
                    since=since,
                ),
            }
            for target in targets
        ]
    return {
        "metric_summary": summary,
        "metric_rows": rows,
        "metric_since": since,
        "metric_window_days": METRICS_WINDOW_DAYS,
    }


def _detail_context(
    request,
    rule: Rule,
    *,
    draft_body: str | None = None,
    publish_form: PublishRuleForm | None = None,
    validation: ValidationResult | None = None,
    diff=None,
    metadata_form: RuleMetadataForm | None = None,
) -> dict:
    latest = rule.latest_version
    if draft_body is None:
        draft_body = latest.body if latest else ""
    can_manage = request.user.has_role(Role.ENGINEER)
    is_archived = rule.status == RuleStatus.ARCHIVED
    can_publish = can_manage and not is_archived
    if publish_form is None:
        publish_form = PublishRuleForm(
            rule=rule,
            initial={"body": draft_body, "bump": VersionBump.PATCH.value},
        )
    if diff is None:
        old_label, new_label = _diff_labels(latest)
        diff = build_diff(
            latest.body if latest else "",
            draft_body,
            old_label=old_label,
            new_label=new_label,
        )
    if metadata_form is None:
        metadata_form = RuleMetadataForm(rule=rule)
    versions = list(rule.versions.all())
    targets = list(
        DeploymentTarget.objects.filter(platform=rule.platform, is_active=True).order_by(
            "environment", "name"
        )
    )
    states = {
        state.target_id: state
        for state in DeploymentState.objects.filter(rule=rule).select_related(
            "target", "current_version"
        )
    }
    managed_history = {
        row["target_id"]: row["total"]
        for row in (
            Deployment.objects.filter(
                rule=rule,
                target__in=targets,
                remote_kind="managed",
                status__in=[DeploymentStatus.SYNCED, DeploymentStatus.DISABLED],
            )
            .exclude(action=DeploymentAction.DRIFT_CHECK)
            .values("target_id")
            .annotate(total=Count("id"))
        )
    }
    deployment_rows = [
        {
            "target": target,
            "state": states.get(target.pk),
            "managed_can_rollback": managed_history.get(target.pk, 0) >= 2,
        }
        for target in targets
    ]
    deployed_target_count = sum(
        1 for row in deployment_rows if row["state"] is not None and row["state"].remote_id
    )
    latest_deployment = (
        Deployment.objects.filter(rule=rule)
        .select_related("target", "rule_version")
        .order_by("-created_at")
        .first()
    )
    payload_fit = None
    if latest is not None:
        try:
            payload_fit = connector_payload_fit(rule.platform, latest)
        except ConnectorMetadataError:
            payload_fit = None
    try:
        orphan_commits = orphaned_commits_for_rule(rule)
    except Exception:  # noqa: BLE001
        logger.debug("Could not inspect rule Git history", exc_info=True)
        orphan_commits = []
    return {
        "rule": rule,
        "latest_version": latest,
        "versions": versions,
        "orphan_commits": orphan_commits,
        "draft_body": draft_body,
        "publish_form": publish_form,
        "metadata_form": metadata_form,
        "validation": validation,
        "diff": diff,
        "can_publish": can_publish,
        "can_manage": can_manage,
        "is_archived": is_archived,
        "deployment_rows": deployment_rows,
        "deployed_target_count": deployed_target_count,
        "latest_deployment": latest_deployment,
        "has_deployment_targets": bool(targets),
        "supports_managed_rules": connector_supports_managed_rules(rule.platform),
        "payload_fit": payload_fit,
        **_metric_context(rule),
        "query_language": QUERY_LANGUAGES.get(rule.platform, "plaintext"),
        "query_extension": PLATFORM_QUERY_EXTENSIONS.get(rule.platform, "query"),
    }


@login_required
@require_GET
def tag_search(request):
    """Return a small page of normalized tag names for catalog autocomplete."""
    query = request.GET.get("q", "").strip()
    tags = Tag.objects.order_by("name")
    if query:
        tags = tags.filter(name__icontains=query)
    names = list(tags.values_list("name", flat=True)[:TAG_SEARCH_LIMIT])
    return JsonResponse({"results": names})


@login_required
def rule_list(request):
    form = RuleFilterForm(request.GET or None)
    rules = form.filter_queryset(_rule_queryset())
    context = {
        "form": form,
        "rules": rules,
        "rule_count": rules.count(),
        "can_sync": request.user.has_role(Role.ENGINEER),
    }
    template = "rules/_rule_table.html" if _is_htmx(request) else "rules/list.html"
    if template == "rules/list.html":
        context["tag_options"] = Tag.objects.order_by("name").values_list("name", flat=True)
    return render(request, template, context)


@role_required(Role.ENGINEER)
@require_POST
def rule_sync(request):
    """Pull the Git rules repository and import changes on demand."""
    try:
        result = sync_rules(actor=request.user)
    except Exception as exc:  # noqa: BLE001
        logger.exception("Manual Git sync failed")
        record_audit(
            request.user,
            "rule.sync_git",
            metadata={"status": "error", "error_type": exc.__class__.__name__},
        )
        messages.error(request, f"Git sync failed: {exc}")
        return redirect("rules:list")

    record_audit(
        request.user,
        "rule.sync_git",
        metadata={
            "status": "success",
            "created": len(result.created),
            "updated": len(result.updated),
            "archived": len(result.archived),
            "reconciled": len(result.adopted_commits),
            "orphaned": len(result.orphaned_commits),
            "errors": len(result.errors),
        },
    )
    summary = (
        f"Git sync complete: {len(result.created)} created, "
        f"{len(result.updated)} updated, {len(result.archived)} archived"
    )
    if result.adopted_commits:
        summary += f", {len(result.adopted_commits)} reconciled"
    if result.orphaned_commits:
        summary += f", {len(result.orphaned_commits)} orphaned"
    if result.errors:
        details = "; ".join(result.errors[:3])
        messages.warning(request, f"{summary}. {len(result.errors)} error(s): {details}")
    else:
        messages.success(request, f"{summary}.")
    return redirect("rules:list")


@login_required
def rule_detail(request, pk):
    rule = _get_rule(pk)
    return render(request, "rules/detail.html", _detail_context(request, rule))


@login_required
def rule_validate(request, pk):
    if request.method != "POST":
        return redirect("rules:detail", pk=pk)
    rule = _get_rule(pk)
    form = RuleBodyForm(request.POST)
    if form.is_valid():
        body = form.cleaned_data["body"]
        result = validate_body(rule.platform, body)
    else:
        body = request.POST.get("body", "")
        result = ValidationResult(
            platform=rule.platform,
            issues=(
                ValidationIssue(
                    "Enter a query before validating.",
                ),
            ),
        )
    if _is_htmx(request):
        return render(request, "rules/_validation.html", {"result": result})
    return render(
        request,
        "rules/detail.html",
        _detail_context(request, rule, draft_body=body, validation=result),
    )


@login_required
def rule_diff(request, pk):
    if request.method != "POST":
        return redirect("rules:detail", pk=pk)
    rule = _get_rule(pk)
    latest = rule.latest_version
    form = RuleBodyForm(request.POST)
    body = form.cleaned_data["body"] if form.is_valid() else request.POST.get("body", "")
    old_label, new_label = _diff_labels(latest)
    diff = build_diff(
        latest.body if latest else "",
        body,
        old_label=old_label,
        new_label=new_label,
    )
    if _is_htmx(request):
        return render(request, "rules/_diff.html", {"diff": diff})
    return render(
        request,
        "rules/detail.html",
        _detail_context(request, rule, draft_body=body, diff=diff),
    )


@role_required(Role.ENGINEER)
def rule_publish(request, pk):
    if request.method != "POST":
        return redirect("rules:detail", pk=pk)
    rule = _get_rule(pk)
    if rule.status == RuleStatus.ARCHIVED:
        messages.error(request, "Archived rules cannot be published. Restore the rule first.")
        return redirect("rules:detail", pk=rule.pk)
    form = PublishRuleForm(request.POST, rule=rule)
    if form.is_valid():
        try:
            version = publish_rule_version(
                rule=rule,
                body=form.cleaned_data["body"],
                bump=form.cleaned_data["bump"],
                author=request.user,
                change_summary=form.cleaned_data["change_summary"],
            )
        except (VersionConflict, ArchivedRuleError) as exc:
            form.add_error(None, str(exc))
        except Exception as exc:  # noqa: BLE001
            logger.exception("Rule publish failed", extra={"rule_id": str(rule.pk)})
            form.add_error(None, f"Could not publish this version: {exc}")
        else:
            messages.success(request, f"Published {rule.name} v{version.semver}.")
            return redirect("rules:version", pk=rule.pk, version=version.semver)
    return render(
        request,
        "rules/detail.html",
        _detail_context(
            request,
            rule,
            draft_body=request.POST.get("body", ""),
            publish_form=form,
        ),
        status=400,
    )


@role_required(Role.ENGINEER)
def rule_metadata(request, pk):
    if request.method != "POST":
        return redirect("rules:detail", pk=pk)
    rule = _get_rule(pk)
    previous_version = rule.latest_version
    if rule.status == RuleStatus.ARCHIVED:
        messages.error(request, "Archived rules cannot be edited. Restore the rule first.")
        return redirect("rules:detail", pk=rule.pk)
    form = RuleMetadataForm(request.POST, rule=rule)
    if form.is_valid():
        try:
            version = update_rule_metadata(
                rule=rule,
                name=form.cleaned_data["name"],
                description=form.cleaned_data["description"],
                severity=form.cleaned_data["severity"],
                tags=form.cleaned_data["tags"],
                bump=form.cleaned_data["bump"],
                author=request.user,
                change_summary=form.cleaned_data["change_summary"],
            )
        except (VersionConflict, ArchivedRuleError) as exc:
            form.add_error(None, str(exc))
        except Exception as exc:  # noqa: BLE001
            logger.exception("Rule metadata update failed", extra={"rule_id": str(rule.pk)})
            form.add_error(None, f"Could not update rule metadata: {exc}")
        else:
            if previous_version is not None and version.pk == previous_version.pk:
                messages.info(request, "No metadata changes detected.")
            else:
                messages.success(request, f"Updated metadata as v{version.semver}.")
            return redirect("rules:detail", pk=rule.pk)
    return render(
        request,
        "rules/detail.html",
        _detail_context(request, rule, metadata_form=form),
        status=400,
    )


@role_required(Role.ENGINEER)
def rule_archive(request, pk):
    if request.method != "POST":
        return redirect("rules:detail", pk=pk)
    rule = _get_rule(pk)
    archive_rule(rule=rule, actor=request.user)
    disable_deployments = request.POST.get("disable_deployments") in {"1", "on", "true"}
    queued: list[str] = []
    skipped: list[str] = []
    if disable_deployments:
        targets = DeploymentTarget.objects.filter(
            platform=rule.platform,
            is_active=True,
        ).order_by("environment", "name")
        for target in targets:
            try:
                deployment = deployment_services.request_disable(
                    rule=rule,
                    target=target,
                    actor=request.user,
                    message="Disable deployment when archiving rule",
                )
            except DeploymentError as exc:
                skipped.append(f"{target.name}: {exc}")
            else:
                deploy_rule_deployment.delay(str(deployment.pk))
                queued.append(target.name)
    message = f"Archived {rule.name}."
    if queued:
        message += f" Queued disable for {', '.join(queued)}."
    messages.success(request, message)
    if skipped:
        messages.warning(request, f"Skipped disable for: {'; '.join(skipped)}.")
    return redirect("rules:detail", pk=rule.pk)


@role_required(Role.ENGINEER)
def rule_restore(request, pk):
    if request.method != "POST":
        return redirect("rules:detail", pk=pk)
    rule = _get_rule(pk)
    restore_rule(rule=rule, actor=request.user)
    messages.success(request, f"Restored {rule.name}.")
    return redirect("rules:detail", pk=rule.pk)


@login_required
def rule_version_detail(request, pk, version):
    try:
        major, minor, patch = parse_semver(version)
    except ValueError as exc:
        raise Http404("Invalid version") from exc

    rule = _get_rule(pk)
    versions = list(rule.versions.all())
    selected = next((item for item in versions if item.semver == version), None)
    if selected is None or (selected.major, selected.minor, selected.patch) != (
        major,
        minor,
        patch,
    ):
        raise Http404("Version not found")

    index = versions.index(selected)
    previous = versions[index + 1] if index + 1 < len(versions) else None
    diff = build_diff(
        previous.body if previous else "",
        selected.body,
        old_label=f"v{previous.semver}" if previous else "Empty",
        new_label=f"v{selected.semver}",
    )
    return render(
        request,
        "rules/version_detail.html",
        {
            "rule": rule,
            "version": selected,
            "previous_version": previous,
            "diff": diff,
            "query_extension": PLATFORM_QUERY_EXTENSIONS.get(rule.platform, "query"),
        },
    )


@login_required
def rule_orphan_detail(request, pk, sha):
    rule = _get_rule(pk)
    commit = get_orphaned_commit(rule, sha)
    if commit is None:
        raise Http404("Orphaned commit not found")
    versions = list(rule.versions.all())
    indexed_same = next((version for version in versions if version.semver == commit.version), None)
    if indexed_same is not None:
        baseline = indexed_same
    else:
        major, minor, patch = parse_semver(commit.version)
        baseline = next(
            (
                version
                for version in versions
                if (version.major, version.minor, version.patch) < (major, minor, patch)
            ),
            None,
        )
    diff = build_diff(
        baseline.body if baseline else "",
        commit.body,
        old_label=f"v{baseline.semver}" if baseline else "Empty",
        new_label=f"v{commit.version} (orphaned commit {commit.short_sha})",
    )
    return render(
        request,
        "rules/orphan_detail.html",
        {
            "rule": rule,
            "commit": commit,
            "baseline_version": baseline,
            "diff": diff,
            "query_extension": PLATFORM_QUERY_EXTENSIONS.get(rule.platform, "query"),
        },
    )
