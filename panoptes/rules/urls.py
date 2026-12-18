from django.urls import path

from panoptes.rules import views

app_name = "rules"

urlpatterns = [
    path("", views.rule_list, name="list"),
    path("sync/", views.rule_sync, name="sync"),
    path("tags/", views.tag_search, name="tag_search"),
    path("<uuid:pk>/", views.rule_detail, name="detail"),
    path("<uuid:pk>/validate/", views.rule_validate, name="validate"),
    path("<uuid:pk>/diff/", views.rule_diff, name="diff"),
    path("<uuid:pk>/publish/", views.rule_publish, name="publish"),
    path("<uuid:pk>/metadata/", views.rule_metadata, name="metadata"),
    path("<uuid:pk>/archive/", views.rule_archive, name="archive"),
    path("<uuid:pk>/restore/", views.rule_restore, name="restore"),
    path("<uuid:pk>/versions/<str:version>/", views.rule_version_detail, name="version"),
    path("<uuid:pk>/orphans/<str:sha>/", views.rule_orphan_detail, name="orphan"),
]
