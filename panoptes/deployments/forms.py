from django import forms


class DeployRequestForm(forms.Form):
    target_id = forms.UUIDField()
    version_id = forms.UUIDField(required=False)
    overwrite = forms.BooleanField(required=False)


class RollbackRequestForm(forms.Form):
    target_id = forms.UUIDField()
    version_id = forms.UUIDField()


class DriftCheckForm(forms.Form):
    target_id = forms.UUIDField()
