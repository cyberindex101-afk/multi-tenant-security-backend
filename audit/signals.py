from django.contrib.auth.signals import user_logged_in, user_login_failed
from django.dispatch import receiver

from .models import record


@receiver(user_logged_in)
def audit_login(sender, request, user, **kwargs):
    if request is not None and getattr(user, "is_staff", False):
        record(request, user.tenant, "admin_login", actor=user)


@receiver(user_login_failed)
def audit_login_failed(sender, credentials, request=None, **kwargs):
    if request is not None and request.path.startswith("/admin"):
        record(request, None, "admin_login_failed", username=str(credentials.get("username", ""))[:254])
