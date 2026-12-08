import json

from django.contrib import admin
from django.utils.html import format_html

from tenants.models import Tenant

from .models import SecurityEvent
from .redaction import redact


@admin.register(SecurityEvent)
class SecurityEventAdmin(admin.ModelAdmin):
    list_display = ("id", "tenant", "event_type", "severity", "source_ip", "created_at")
    list_filter = ("severity", "event_type")
    search_fields = ("source_ip",)
    fields = ("tenant", "event_type", "severity", "source_ip", "redacted_payload", "created_at")
    readonly_fields = fields

    @admin.display(description="Payload (sensitive values masked)")
    def redacted_payload(self, obj):
        return format_html("<pre>{}</pre>", json.dumps(redact(obj.payload), indent=2, sort_keys=True))

    def get_queryset(self, request):
        qs = super().get_queryset(request)
        if request.user.is_superuser:
            return qs
        return qs.filter(tenant_id=request.user.tenant_id)

    def get_list_filter(self, request):
        if request.user.is_superuser:
            return ("severity", "event_type", "tenant")
        return self.list_filter

    def formfield_for_foreignkey(self, db_field, request, **kwargs):
        if db_field.name == "tenant" and not request.user.is_superuser:
            kwargs["queryset"] = Tenant.objects.filter(id=request.user.tenant_id)
        return super().formfield_for_foreignkey(db_field, request, **kwargs)

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
