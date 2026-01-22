from django.contrib import admin
from .models import SecurityEvent

@admin.register(SecurityEvent)
class SecurityEventAdmin(admin.ModelAdmin):
    list_display = (
        "id",
        "tenant",
        "event_type",
        "severity",
        "source_ip",
        "created_at",
    )
    list_filter = ("severity", "event_type", "tenant")
    search_fields = ("source_ip",)
    readonly_fields = ("created_at",)



    def get_queryset(self, request):
        qs = super().get_queryset(request)

        if request.user.is_superuser:
            return qs
        
        return qs.filter(tenant=request.user.tenant)
    

