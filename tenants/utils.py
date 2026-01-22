from django.core.exceptions import PermissionDenied

def get_request_tenant(request):
    # 1️⃣ API key tenant
    if request.tenant:
        return request.tenant

    # 2️⃣ Authenticated user tenant (JWT/session)
    user = request.user

    if user and user.is_authenticated:
        tenant = getattr(user, "tenant", None)

        if tenant and tenant.is_active:
            return tenant

        raise PermissionDenied("User has no active tenant")

    raise PermissionDenied("Authentication required")