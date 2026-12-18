from __future__ import annotations

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from panoptes.accounts.models import Role
from panoptes.accounts.rbac import role_required
from panoptes.deployments import services
from panoptes.deployments.errors import DeploymentError
from panoptes.deployments.forms import (
    DeployRequestForm,
    DriftCheckForm,
    ManagedOverrideForm,
    ManagedRollbackForm,
    RollbackRequestForm,
)
from panoptes.deployments.models import Deployment, DeploymentTarget
from panoptes.deployments.tasks import (
    check_deployment_drift,
    deploy_rule_deployment,
)
from panoptes.rules.models import Rule, RuleStatus, RuleVersion


def _target(rule: Rule, target_id) -> DeploymentTarget:
    return get_object_or_404(
        DeploymentTarget,
        pk=target_id,
        platform=rule.platform,
        is_active=True,
    )


def _version(rule: Rule, version_id=None) -> RuleVersion:
    if version_id:
        return get_object_or_404(RuleVersion, pk=version_id, rule=rule)
    version = rule.latest_version
    if version is None:
        raise DeploymentError("This rule has no version to deploy")
    return version


@role_required(Role.ENGINEER)
@require_POST
def request_deploy(request, rule_id):
    rule = get_object_or_404(Rule, pk=rule_id)
    if rule.status == RuleStatus.ARCHIVED:
        messages.error(request, "Cannot deploy an archived rule; restore or unarchive it first.")
        return redirect("rules:detail", pk=rule.pk)
    form = DeployRequestForm(request.POST)
    if not form.is_valid():
        messages.error(request, "Choose a valid deployment target and version.")
        return redirect("rules:detail", pk=rule.pk)

    target = _target(rule, form.cleaned_data["target_id"])
    try:
        version = _version(rule, form.cleaned_data.get("version_id"))
        message = "Overwrite remote drift" if form.cleaned_data.get("overwrite") else ""
        deployment = services.request_deploy(
            rule=rule,
            target=target,
            rule_version=version,
            actor=request.user,
            message=message,
        )
    except DeploymentError as exc:
        messages.error(request, str(exc))
    else:
        deploy_rule_deployment.delay(str(deployment.pk))
        messages.success(
            request,
            f"Queued {rule.name} v{version.semver} for {target.name}.",
        )
    return redirect("rules:detail", pk=rule.pk)


@role_required(Role.ENGINEER)
@require_POST
def request_rollback(request, rule_id):
    rule = get_object_or_404(Rule, pk=rule_id)
    if rule.status == RuleStatus.ARCHIVED:
        messages.error(request, "Cannot roll back an archived rule; restore or unarchive it first.")
        return redirect("rules:detail", pk=rule.pk)
    form = RollbackRequestForm(request.POST)
    if not form.is_valid():
        messages.error(request, "Choose a valid target and version to roll back to.")
        return redirect("rules:detail", pk=rule.pk)

    target = _target(rule, form.cleaned_data["target_id"])
    try:
        version = _version(rule, form.cleaned_data["version_id"])
        deployment = services.request_rollback(
            rule=rule,
            target=target,
            rule_version=version,
            actor=request.user,
            message=f"Rollback to v{version.semver}",
        )
    except DeploymentError as exc:
        messages.error(request, str(exc))
    else:
        deploy_rule_deployment.delay(str(deployment.pk))
        messages.success(
            request,
            f"Queued rollback of {rule.name} to v{version.semver} on {target.name}.",
        )
    return redirect("rules:detail", pk=rule.pk)


@role_required(Role.ENGINEER)
@require_POST
def request_drift_check(request, rule_id):
    rule = get_object_or_404(Rule, pk=rule_id)
    form = DriftCheckForm(request.POST)
    if not form.is_valid():
        messages.error(request, "Choose a valid deployment target.")
        return redirect("rules:detail", pk=rule.pk)

    target = _target(rule, form.cleaned_data["target_id"])
    try:
        deployment = services.request_drift_check(
            rule=rule,
            target=target,
            actor=request.user,
        )
    except DeploymentError as exc:
        messages.error(request, str(exc))
    else:
        check_deployment_drift.delay(str(deployment.pk))
        messages.success(request, f"Queued drift check for {rule.name} on {target.name}.")
    return redirect("rules:detail", pk=rule.pk)


@role_required(Role.ENGINEER)
@require_POST
def request_managed_override(request, rule_id):
    rule = get_object_or_404(Rule, pk=rule_id)
    if rule.status == RuleStatus.ARCHIVED:
        messages.error(
            request,
            "Cannot edit a managed override for an archived rule; restore it first.",
        )
        return redirect("rules:detail", pk=rule.pk)
    form = ManagedOverrideForm(request.POST)
    if not form.is_valid():
        messages.error(request, "Choose a target and valid managed override values.")
        return redirect("rules:detail", pk=rule.pk)

    target = _target(rule, form.cleaned_data["target_id"])
    try:
        deployment = services.request_managed_override(
            rule=rule,
            target=target,
            remote_id=form.cleaned_data["remote_id"],
            enabled=form.cleaned_data["enabled"],
            generate_issue=form.cleaned_data["generate_issue"],
            scope_exclusions=form.cleaned_data["scope_exclusions"],
            actor=request.user,
        )
    except DeploymentError as exc:
        messages.error(request, str(exc))
    else:
        deploy_rule_deployment.delay(str(deployment.pk))
        messages.success(
            request,
            f"Queued managed override update for {rule.name} on {target.name}.",
        )
    return redirect("rules:detail", pk=rule.pk)


@role_required(Role.ENGINEER)
@require_POST
def request_managed_rollback(request, rule_id):
    rule = get_object_or_404(Rule, pk=rule_id)
    if rule.status == RuleStatus.ARCHIVED:
        messages.error(
            request,
            "Cannot roll back a managed override for an archived rule; restore it first.",
        )
        return redirect("rules:detail", pk=rule.pk)
    form = ManagedRollbackForm(request.POST)
    if not form.is_valid():
        messages.error(request, "Choose a valid deployment target.")
        return redirect("rules:detail", pk=rule.pk)

    target = _target(rule, form.cleaned_data["target_id"])
    try:
        deployment = services.request_managed_rollback(
            rule=rule,
            target=target,
            actor=request.user,
        )
    except DeploymentError as exc:
        messages.error(request, str(exc))
    else:
        deploy_rule_deployment.delay(str(deployment.pk))
        messages.success(request, f"Queued managed override rollback for {rule.name}.")
    return redirect("rules:detail", pk=rule.pk)


@login_required
def deployment_detail(request, pk):
    deployment = get_object_or_404(
        Deployment.objects.select_related(
            "rule",
            "rule_version",
            "target",
            "requested_by",
            "previous_deployment",
            "rollback_of",
        ),
        pk=pk,
    )
    return render(
        request,
        "deployments/detail.html",
        {
            "deployment": deployment,
            "drift_differences": deployment.drift.get("differences", ()),
        },
    )
