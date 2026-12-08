import json

from django.conf import settings
from rest_framework import serializers

from .models import SecurityEvent

SEVERITY_CHOICES = ("low", "medium", "high", "critical")


class LowercaseChoiceField(serializers.ChoiceField):
    def to_internal_value(self, data):
        if isinstance(data, str):
            data = data.strip().lower()
        return super().to_internal_value(data)


class SecurityEventSerializer(serializers.ModelSerializer):
    severity = LowercaseChoiceField(choices=SEVERITY_CHOICES)

    class Meta:
        model = SecurityEvent
        fields = ["id", "event_type", "severity", "source_ip", "payload", "created_at"]
        read_only_fields = ["id", "created_at"]

    def validate_payload(self, value):
        if not isinstance(value, dict):
            raise serializers.ValidationError("payload must be a JSON object.")
        size = len(json.dumps(value).encode("utf-8"))
        if size > settings.SECURITY_EVENT_MAX_PAYLOAD_BYTES:
            raise serializers.ValidationError(
                f"payload is {size} bytes; the limit is {settings.SECURITY_EVENT_MAX_PAYLOAD_BYTES}."
            )
        return value


class SecurityEventSummarySerializer(SecurityEventSerializer):
    class Meta(SecurityEventSerializer.Meta):
        fields = ["id", "event_type", "severity", "source_ip", "created_at"]
