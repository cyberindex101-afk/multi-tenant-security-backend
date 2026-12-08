from django.contrib import admin
from django.contrib.auth.admin import UserAdmin as BaseUserAdmin

from audit.models import record
from tenants.models import Tenant

from .models import User

PRIVILEGED_FIELDS = ("is_superuser", "is_staff", "groups", "user_permissions", "tenant")


@admin.register(User)
class UserAdmin(BaseUserAdmin):
    model = User

    list_display = ("email", "tenant", "role", "is_active", "is_staff")
    list_filter = ("role", "is_staff", "is_active")
    search_fields = ("email",)
    ordering = ("email",)

    fieldsets = (
        (None, {"fields": ("email", "password")}),
        ("Tenant Info", {"fields": ("tenant", "role")}),
        ("Permissions", {"fields": ("is_active", "is_staff", "is_superuser", "groups", "user_permissions")}),
    )

    add_fieldsets = (
        (None, {
            "classes": ("wide",),
            "fields": ("email", "password1", "password2", "tenant", "role", "is_staff", "is_active"),
        }),
    )

    def get_queryset(self, request):
        qs = super().get_queryset(request)
        if request.user.is_superuser:
            return qs
        return qs.filter(tenant_id=request.user.tenant_id, is_superuser=False)

    def get_list_filter(self, request):
        if request.user.is_superuser:
            return ("tenant",) + self.list_filter
        return self.list_filter

    def get_readonly_fields(self, request, obj=None):
        readonly = super().get_readonly_fields(request, obj)
        if request.user.is_superuser:
            return readonly
        return tuple(readonly) + PRIVILEGED_FIELDS

    def formfield_for_foreignkey(self, db_field, request, **kwargs):
        if db_field.name == "tenant" and not request.user.is_superuser:
            kwargs["queryset"] = Tenant.objects.filter(id=request.user.tenant_id)
        return super().formfield_for_foreignkey(db_field, request, **kwargs)

    def save_model(self, request, obj, form, change):
        if not request.user.is_superuser:
            obj.tenant_id = request.user.tenant_id
            obj.is_superuser = False
            if not change:
                obj.is_staff = False
        super().save_model(request, obj, form, change)
        changed = [f for f in (form.changed_data or []) if not f.startswith("password")]
        if not change:
            record(request, obj.tenant, "user_created", user=obj.email, role=obj.role,
                   is_staff=obj.is_staff, is_superuser=obj.is_superuser)
        elif changed:
            record(request, obj.tenant, "user_changed", user=obj.email,
                   fields={f: str(getattr(obj, f, "")) for f in changed if f not in ("groups", "user_permissions")},
                   permissions_changed=any(f in ("groups", "user_permissions") for f in changed))

    def delete_model(self, request, obj):
        record(request, obj.tenant, "user_deleted", user=obj.email)
        super().delete_model(request, obj)

    def delete_queryset(self, request, queryset):
        for obj in queryset:
            record(request, obj.tenant, "user_deleted", user=obj.email)
        super().delete_queryset(request, queryset)

    def user_change_password(self, request, id, form_url=""):
        response = super().user_change_password(request, id, form_url)
        if request.method == "POST" and response.status_code == 302:
            target = self.get_object(request, id)
            if target is not None:
                record(request, target.tenant, "user_password_reset_by_admin", user=target.email)
        return response
