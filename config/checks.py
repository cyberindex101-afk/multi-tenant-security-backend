from django.conf import settings
from django.core.checks import Tags, Warning, register


@register(Tags.security, deploy=True)
def shared_cache_check(app_configs, **kwargs):
    backend = settings.CACHES["default"]["BACKEND"]
    if backend.endswith("LocMemCache"):
        return [
            Warning(
                "Rate limits and admin lockouts use an in-process cache.",
                hint="Set REDIS_URL so all worker processes share the same counters.",
                id="config.W001",
            )
        ]
    return []
