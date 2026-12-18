from django import forms

from panoptes.deployments.services import normalize_scope_exclusions


class DeployRequestForm(forms.Form):
    target_id = forms.UUIDField()
    version_id = forms.UUIDField(required=False)
    overwrite = forms.BooleanField(required=False)


class RollbackRequestForm(forms.Form):
    target_id = forms.UUIDField()
    version_id = forms.UUIDField()


class DriftCheckForm(forms.Form):
    target_id = forms.UUIDField()


class ManagedOverrideForm(forms.Form):
    target_id = forms.UUIDField()
    remote_id = forms.CharField(max_length=200)
    enabled = forms.BooleanField(required=False)
    generate_issue = forms.BooleanField(required=False)
    scope_exclusions = forms.CharField(required=False)

    def clean_scope_exclusions(self):
        return normalize_scope_exclusions(self.cleaned_data.get("scope_exclusions") or "")


class ManagedRollbackForm(forms.Form):
    target_id = forms.UUIDField()
