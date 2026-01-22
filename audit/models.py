from django.db import models
import uuid



class AuditLog(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4)
    tenant = models.ForeignKey("tenants.Tenant", on_delete=models.CASCADE)
    actions = models.CharField(max_length=100)
    ip_addess = models.GenericIPAddressField()
    metadata = models.JSONField(default=dict)
    created_at = models.DateTimeField(auto_now_add=True)
