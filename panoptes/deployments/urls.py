from django.urls import path

from panoptes.deployments import views

app_name = "deployments"

urlpatterns = [
    path("<uuid:rule_id>/deploy/", views.request_deploy, name="deploy"),
    path("<uuid:rule_id>/rollback/", views.request_rollback, name="rollback"),
    path("<uuid:rule_id>/drift/", views.request_drift_check, name="drift"),
    path("<uuid:pk>/", views.deployment_detail, name="detail"),
]
