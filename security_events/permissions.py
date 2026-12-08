from rest_framework.permissions import BasePermission

from users.permissions import READ_ROLES


class SecurityEventAccess(BasePermission):
    def has_permission(self, request, view):
        if view.action == "create":
            return request.tenant is not None

        user = request.user
        return bool(
            user
            and user.is_authenticated
            and user.tenant_id is not None
            and user.role in READ_ROLES
        )
