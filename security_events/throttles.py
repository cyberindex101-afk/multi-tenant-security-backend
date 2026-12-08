from rest_framework.throttling import SimpleRateThrottle


class TenantIngestThrottle(SimpleRateThrottle):
    scope = "ingest"

    def get_cache_key(self, request, view):
        tenant = getattr(request, "tenant", None)
        if tenant is None:
            return None
        return self.cache_format % {"scope": self.scope, "ident": tenant.pk}
