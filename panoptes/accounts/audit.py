from panoptes.accounts.models import AuditLog


def record_audit(actor, action, *, target=None, metadata=None, **kwargs) -> AuditLog:
    target_type = kwargs.get("target_type", "")
    target_id = kwargs.get("target_id", "")
    if target is not None:
        target_type = target._meta.label_lower
        target_id = str(target.pk)
    return AuditLog.objects.create(
        actor=actor if getattr(actor, "is_authenticated", False) else None,
        action=action,
        target_type=target_type,
        target_id=target_id,
        metadata=metadata or {},
    )
