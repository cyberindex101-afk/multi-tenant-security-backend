from rest_framework.permissions import BasePermission

ADMIN = "ADMIN"
ANALYST = "ANALYST"
VIEWER = "VIEWER"

READ_ROLES = (ADMIN, ANALYST, VIEWER)
PAYLOAD_ROLES = (ADMIN, ANALYST)


class IsTenantAdmin(BasePermission):
    def has_permission(self, request, view):
        return bool(request.user and request.user.is_authenticated and request.user.role == ADMIN)


class IsTenantAnalyst(BasePermission):
    def has_permission(self, request, view):
        return bool(request.user and request.user.is_authenticated and request.user.role in (ADMIN, ANALYST))
