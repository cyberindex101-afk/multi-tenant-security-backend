import uuid

from django.db import models

from config.net import client_ip


class AuditLog(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    tenant = models.ForeignKey("tenants.Tenant", on_delete=models.SET_NULL, null=True, blank=True)
    actor = models.ForeignKey("users.User", on_delete=models.SET_NULL, null=True, blank=True)
    action = models.CharField(max_length=100)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    metadata = models.JSONField(default=dict)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"{self.action} on {self.tenant_id}"


def record(request, tenant, action, actor=None, **metadata):
    user = actor or getattr(request, "user", None)
    return AuditLog.objects.create(
        tenant=tenant,
        actor=user if user and user.is_authenticated else None,
        action=action,
        ip_address=client_ip(request) or None,
        metadata=metadata,
    )
