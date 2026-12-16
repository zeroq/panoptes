from django.contrib import admin
from django.urls import include, path

from panoptes.accounts import views as account_views
from panoptes.config.api import api

urlpatterns = [
    path("admin/", admin.site.urls),
    path("accounts/", include("panoptes.accounts.urls")),
    path("rules/", include("panoptes.rules.urls")),
    path("deployments/", include("panoptes.deployments.urls")),
    path("api/", api.urls),
    path("", account_views.dashboard, name="dashboard"),
]
