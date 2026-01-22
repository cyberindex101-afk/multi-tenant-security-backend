from django.contrib import admin
from django.urls import path, include
from rest_framework.routers import DefaultRouter
from rest_framework_simplejwt.views import (
    TokenObtainPairView,
    TokenRefreshView,
)
from security_events.views import SecurityEventViewSet

router = DefaultRouter()
router.register(r"security/events", SecurityEventViewSet, basename="security-events")

urlpatterns = [
    path("admin/", admin.site.urls),

    # JWT auth endpoints
    path("api/token/", TokenObtainPairView.as_view(), name="token_obtain_pair"),
    path("api/token/refresh/", TokenRefreshView.as_view(), name="token_refresh"),

    # Existing API routes
    path("api/", include(router.urls)),
]