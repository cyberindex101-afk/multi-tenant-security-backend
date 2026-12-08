from django.contrib import admin, messages

from audit.models import record

from .models import Tenant


def _show_key_once(modeladmin, request, tenant):
    modeladmin.message_user(
        request,
        f"API key for {tenant.name}: {tenant.plaintext_api_key} - copy it now; it will not be shown again.",
        messages.WARNING,
    )


@admin.register(Tenant)
class TenantAdmin(admin.ModelAdmin):
    list_display = ("name", "slug", "api_key_hint", "is_active", "created_at")
    search_fields = ("name", "slug")
    readonly_fields = ("api_key_hint", "created_at")
    actions = ["rotate_api_key"]

    def get_queryset(self, request):
        qs = super().get_queryset(request)
        if request.user.is_superuser:
            return qs
        return qs.filter(id=request.user.tenant_id)

    def has_add_permission(self, request):
        return request.user.is_superuser

    def has_delete_permission(self, request, obj=None):
        return request.user.is_superuser

    def save_model(self, request, obj, form, change):
        super().save_model(request, obj, form, change)
        if not change:
            _show_key_once(self, request, obj)
            record(request, obj, "tenant_created", tenant_name=obj.name)
        elif form.changed_data:
            record(request, obj, "tenant_changed", tenant_name=obj.name,
                   fields={f: str(form.cleaned_data.get(f)) for f in form.changed_data})

    def delete_model(self, request, obj):
        record(request, None, "tenant_deleted", tenant_name=obj.name, tenant_id=str(obj.id))
        super().delete_model(request, obj)

    def delete_queryset(self, request, queryset):
        for obj in queryset:
            record(request, None, "tenant_deleted", tenant_name=obj.name, tenant_id=str(obj.id))
        super().delete_queryset(request, queryset)

    @admin.action(description="Rotate API key (the old key stops working immediately)")
    def rotate_api_key(self, request, queryset):
        for tenant in queryset:
            tenant.issue_api_key()
            tenant.save(update_fields=["api_key_hash", "api_key_hint"])
            record(request, tenant, "api_key_rotated", tenant_name=tenant.name)
            _show_key_once(self, request, tenant)
