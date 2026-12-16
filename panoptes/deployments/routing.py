from django.urls import path

from panoptes.deployments.consumers import DeploymentProgressConsumer

websocket_urlpatterns = [
    path(
        "ws/deployments/<uuid:deployment_id>/",
        DeploymentProgressConsumer.as_asgi(),
    ),
]
