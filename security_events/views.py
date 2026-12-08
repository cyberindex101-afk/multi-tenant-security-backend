from rest_framework import mixins, viewsets

from tenants.utils import get_ingest_tenant, get_user_tenant
from users.permissions import PAYLOAD_ROLES

from .models import SecurityEvent
from .permissions import SecurityEventAccess
from .serializers import SecurityEventSerializer, SecurityEventSummarySerializer
from .throttles import TenantIngestThrottle


class SecurityEventViewSet(
    mixins.CreateModelMixin,
    mixins.ListModelMixin,
    mixins.RetrieveModelMixin,
    viewsets.GenericViewSet,
):
    serializer_class = SecurityEventSerializer
    permission_classes = [SecurityEventAccess]

    def get_serializer_class(self):
        user = self.request.user
        if self.action != "create" and getattr(user, "role", None) not in PAYLOAD_ROLES:
            return SecurityEventSummarySerializer
        return SecurityEventSerializer

    def get_throttles(self):
        if self.action == "create":
            return [TenantIngestThrottle()]
        return super().get_throttles()

    def get_queryset(self):
        return SecurityEvent.objects.for_tenant(get_user_tenant(self.request))

    def perform_create(self, serializer):
        serializer.save(tenant=get_ingest_tenant(self.request))
