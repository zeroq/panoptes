from __future__ import annotations

from typing import Any

from asgiref.sync import async_to_sync
from channels.layers import get_channel_layer

from panoptes.deployments.models import Deployment


def deployment_group_name(deployment_id) -> str:
    return f"deployment.{deployment_id}"


def broadcast_deployment(
    deployment: Deployment,
    event: str,
    *,
    message: str = "",
    extra: dict[str, Any] | None = None,
) -> None:
    channel_layer = get_channel_layer()
    if channel_layer is None:
        return
    payload = {
        "event": event,
        "deployment_id": str(deployment.pk),
        "status": deployment.status,
        "status_label": deployment.get_status_display(),
        "message": message or deployment.message,
        "terminal": deployment.is_terminal,
    }
    if extra:
        payload.update(extra)
    async_to_sync(channel_layer.group_send)(
        deployment_group_name(deployment.pk),
        {"type": "deployment.progress", "payload": payload},
    )
