from django.core.exceptions import PermissionDenied
from tenants.models import Tenant


class TenantMiddleware:
  
    EXCLUDED_PATH_PREFIXES = (
        "/admin",
        "/static",
        "/media",
        "/health",
        "/api/token",
        "/api/token/refresh",
    )

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        # Always set tenant to avoid AttributeError
        request.tenant = None

        # API-key based access ONLY
        api_key = request.headers.get("X-API-KEY")

        if api_key:
            try:
                request.tenant = Tenant.objects.get(
                    api_key=api_key,
                    is_active=True
                )
            except Tenant.DoesNotExist:
                request.tenant = None

        return self.get_response(request)