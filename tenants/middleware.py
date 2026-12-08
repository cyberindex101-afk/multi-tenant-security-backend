import hmac

from tenants.models import Tenant, hash_api_key


class TenantMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        request.tenant = None

        api_key = request.headers.get("X-API-KEY", "")
        if api_key:
            presented_hash = hash_api_key(api_key)
            tenant = Tenant.objects.filter(api_key_hash=presented_hash, is_active=True).first()
            if tenant and hmac.compare_digest(tenant.api_key_hash, presented_hash):
                request.tenant = tenant

        return self.get_response(request)
