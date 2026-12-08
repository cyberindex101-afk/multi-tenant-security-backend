from django.core.exceptions import PermissionDenied


def get_ingest_tenant(request):
    tenant = getattr(request, "tenant", None)
    if tenant is None:
        raise PermissionDenied("A valid tenant API key is required")
    return tenant


def get_user_tenant(request):
    user = getattr(request, "user", None)
    if not (user and user.is_authenticated):
        raise PermissionDenied("Authentication required")
    tenant = getattr(user, "tenant", None)
    if tenant is None or not tenant.is_active:
        raise PermissionDenied("User has no active tenant")
    return tenant
