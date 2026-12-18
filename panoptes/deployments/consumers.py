from __future__ import annotations

from channels.db import database_sync_to_async
from channels.generic.websocket import AsyncJsonWebsocketConsumer

from panoptes.deployments.models import Deployment
from panoptes.deployments.progress import deployment_group_name


class DeploymentProgressConsumer(AsyncJsonWebsocketConsumer):
    async def connect(self):
        user = self.scope.get("user")
        if user is None or not user.is_authenticated:
            await self.close(code=4401)
            return

        self.deployment_id = self.scope["url_route"]["kwargs"]["deployment_id"]
        snapshot = await self._snapshot()
        if snapshot is None:
            await self.close(code=4404)
            return

        self.group_name = deployment_group_name(self.deployment_id)
        await self.channel_layer.group_add(self.group_name, self.channel_name)
        await self.accept()
        await self.send_json(snapshot)

    async def disconnect(self, close_code):
        group_name = getattr(self, "group_name", None)
        if group_name:
            await self.channel_layer.group_discard(group_name, self.channel_name)

    async def deployment_progress(self, event):
        await self.send_json(event["payload"])

    @database_sync_to_async
    def _snapshot(self):
        deployment = (
            Deployment.objects.select_related("rule", "target", "rule_version")
            .filter(pk=self.deployment_id)
            .first()
        )
        if deployment is None:
            return None
        return {
            "event": "snapshot",
            "deployment_id": str(deployment.pk),
            "status": deployment.status,
            "status_label": deployment.get_status_display(),
            "message": deployment.message,
            "terminal": deployment.is_terminal,
            "rule": deployment.rule.name,
            "version": deployment.rule_version.semver if deployment.rule_version_id else "",
            "remote_kind": deployment.remote_kind or "custom",
            "target": deployment.target.name,
        }
