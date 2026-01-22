from rest_framework.viewsets import ModelViewSet
from .models import SecurityEvent
from .serializers import SecurityEventSerializer
from rest_framework.permissions import AllowAny
from tenants.utils import get_request_tenant




class SecurityEventViewSet(ModelViewSet):
    serializer_class = SecurityEventSerializer
    permission_classes = [AllowAny]

    def get_queryset(self):
        tenant = get_request_tenant(self.request)
        return SecurityEvent.objects.for_tenant(tenant)
    

    def perform_create(self, serializer):
        serializer.save(tenant=self.request.tenant)





    