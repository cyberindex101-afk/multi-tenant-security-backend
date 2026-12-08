import hashlib
import secrets
import uuid

from django.db import models

API_KEY_PREFIX = "mt_"


def hash_api_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.strip().encode("utf-8")).hexdigest()


class Tenant(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)

    name = models.CharField(max_length=255)
    slug = models.SlugField(unique=True)

    api_key_hash = models.CharField(max_length=64, unique=True, editable=False)
    api_key_hint = models.CharField(max_length=16, editable=False, blank=True)

    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.name

    def issue_api_key(self) -> str:
        raw_key = API_KEY_PREFIX + secrets.token_urlsafe(32)
        self.api_key_hash = hash_api_key(raw_key)
        self.api_key_hint = raw_key[:10]
        self.plaintext_api_key = raw_key
        return raw_key

    def save(self, *args, **kwargs):
        if not self.api_key_hash:
            self.issue_api_key()
        super().save(*args, **kwargs)
