from __future__ import annotations

from django import forms
from django.db.models import Q

from panoptes.accounts.forms import INPUT_CLASS
from panoptes.rules.models import Platform, Rule, RuleStatus, Severity, VersionBump
from panoptes.rules.tags import normalize_tags
from panoptes.rules.validation import validate_body


def _choices(label: str, choices) -> list[tuple[str, str]]:
    return [("", label), *choices]


class StyledFormMixin:
    def _style(self) -> None:
        for field in self.fields.values():
            field.widget.attrs.setdefault("class", INPUT_CLASS)


class RuleFilterForm(StyledFormMixin, forms.Form):
    q = forms.CharField(
        required=False,
        label="Search",
        widget=forms.SearchInput(
            attrs={
                "class": f"{INPUT_CLASS} pl-9",
                "placeholder": "Search rules…",
                "autocomplete": "off",
            }
        ),
    )
    platform = forms.ChoiceField(
        required=False,
        label="Platform",
        choices=_choices("All platforms", Platform.choices),
    )
    severity = forms.ChoiceField(
        required=False,
        label="Severity",
        choices=_choices("All severities", Severity.choices),
    )
    status = forms.ChoiceField(
        required=False,
        label="Status",
        choices=_choices("All statuses", RuleStatus.choices),
    )
    tag = forms.CharField(
        required=False,
        label="Tag",
        widget=forms.TextInput(
            attrs={
                "list": "tag-options",
                "placeholder": "All tags",
                "autocomplete": "off",
            }
        ),
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._style()

    def filter_queryset(self, queryset):
        if not self.is_bound or not self.is_valid():
            return queryset.exclude(status=RuleStatus.ARCHIVED)
        data = self.cleaned_data
        query = data.get("q", "").strip()
        if query:
            queryset = queryset.filter(
                Q(name__icontains=query)
                | Q(description__icontains=query)
                | Q(owner__username__icontains=query)
                | Q(tag_links__name__icontains=query)
            ).distinct()
        if data.get("platform"):
            queryset = queryset.filter(platform=data["platform"])
        if data.get("severity"):
            queryset = queryset.filter(severity=data["severity"])
        tag = data.get("tag", "").strip()
        if tag:
            try:
                tag = normalize_tags([tag])[0]
            except ValueError:
                queryset = queryset.none()
            else:
                queryset = queryset.filter(tag_links__name=tag)
        if data.get("status"):
            queryset = queryset.filter(status=data["status"])
        else:
            queryset = queryset.exclude(status=RuleStatus.ARCHIVED)
        return queryset


class RuleBodyForm(StyledFormMixin, forms.Form):
    body = forms.CharField(required=True, widget=forms.Textarea())

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._style()


class RuleMetadataForm(StyledFormMixin, forms.Form):
    name = forms.CharField(max_length=200, label="Name")
    description = forms.CharField(
        required=False,
        label="Description",
        widget=forms.Textarea(attrs={"rows": 3}),
    )
    severity = forms.ChoiceField(label="Severity", choices=Severity.choices)
    tags = forms.CharField(
        required=False,
        label="Tags",
        help_text="Comma-separated, e.g. identity, cloud",
        widget=forms.TextInput(attrs={"placeholder": "identity, cloud"}),
    )
    bump = forms.ChoiceField(label="Version bump", choices=VersionBump.choices)
    change_summary = forms.CharField(
        required=False,
        label="Change summary",
        max_length=2000,
        widget=forms.Textarea(attrs={"rows": 2, "placeholder": "Why is this metadata changing?"}),
    )

    def __init__(self, *args, rule: Rule, **kwargs):
        self.rule = rule
        super().__init__(*args, **kwargs)
        if not self.is_bound:
            self.initial.update(
                {
                    "name": rule.name,
                    "description": rule.description,
                    "severity": rule.severity,
                    "tags": ", ".join(rule.tags or []),
                    "bump": VersionBump.PATCH.value,
                }
            )
        self._style()

    def clean_name(self) -> str:
        name = self.cleaned_data["name"].strip()
        if not name:
            raise forms.ValidationError("Rule name cannot be empty.")
        return name

    def clean_tags(self) -> list[str]:
        raw = self.cleaned_data["tags"]
        parts = [part for part in raw.split(",") if part.strip()]
        try:
            return normalize_tags(parts)
        except ValueError as exc:
            raise forms.ValidationError(str(exc)) from exc


class PublishRuleForm(StyledFormMixin, forms.Form):
    body = forms.CharField(required=True, widget=forms.HiddenInput(attrs={"id": "publish-body"}))
    bump = forms.ChoiceField(
        label="Version bump",
        choices=VersionBump.choices,
        initial=VersionBump.PATCH,
    )
    change_summary = forms.CharField(
        required=False,
        label="Change summary",
        max_length=2000,
        widget=forms.Textarea(
            attrs={
                "rows": 3,
                "placeholder": "What changed and why?",
            }
        ),
    )

    def __init__(self, *args, rule: Rule, **kwargs):
        self.rule = rule
        super().__init__(*args, **kwargs)
        self._style()

    def clean_body(self) -> str:
        body = self.cleaned_data["body"]
        result = validate_body(self.rule.platform, body)
        if result.errors:
            messages = [
                f"Line {issue.line}: {issue.message}" if issue.line else issue.message
                for issue in result.errors
            ]
            raise forms.ValidationError(messages)
        self.validation_result = result
        return body
