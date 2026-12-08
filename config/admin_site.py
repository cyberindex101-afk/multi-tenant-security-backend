import hashlib

from django.conf import settings
from django.contrib import admin
from django.core.cache import cache
from django.http import HttpResponse

from config.net import client_ip


def _counters(request):
    ip = client_ip(request) or "unknown"
    username = request.POST.get("username", "").strip().lower()
    pair = hashlib.sha256(f"{ip}|{username}".encode()).hexdigest()
    return [
        (f"admin-login-fail:ip:{ip}", settings.ADMIN_LOGIN_MAX_FAILURES_PER_IP),
        (f"admin-login-fail:pair:{pair}", settings.ADMIN_LOGIN_MAX_FAILURES),
    ]


class ThrottledAdminSite(admin.AdminSite):
    def login(self, request, extra_context=None):
        if request.method != "POST":
            return super().login(request, extra_context)

        counters = _counters(request)
        if any(cache.get(key, 0) >= limit for key, limit in counters):
            return HttpResponse(
                "Too many failed login attempts. Try again later.",
                status=429,
                headers={"Retry-After": str(settings.ADMIN_LOGIN_LOCKOUT_SECONDS)},
            )

        response = super().login(request, extra_context)

        if response.status_code == 302:
            cache.delete(counters[1][0])
        else:
            for key, _limit in counters:
                cache.add(key, 0, settings.ADMIN_LOGIN_LOCKOUT_SECONDS)
                cache.incr(key)
        return response
