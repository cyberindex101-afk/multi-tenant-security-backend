from unittest import mock

from django.core.cache import cache
from django.test import TestCase, override_settings
from rest_framework.test import APIClient

from security_events.admin import SecurityEventAdmin
from security_events.models import SecurityEvent
from security_events.redaction import MASK, redact
from security_events.throttles import TenantIngestThrottle
from tenants.models import Tenant
from users.models import User

from .net import client_ip

PW = "a-long-test-password-123"
EVENT = {"event_type": "x", "severity": "low", "source_ip": "1.1.1.1", "payload": {}}


class FakeRequest:
    def __init__(self, remote, xff=None):
        self.META = {"REMOTE_ADDR": remote}
        if xff:
            self.META["HTTP_X_FORWARDED_FOR"] = xff


class ClientIpTests(TestCase):
    @override_settings(TRUSTED_PROXY_COUNT=0)
    def test_forwarded_header_ignored_without_trusted_proxies(self):
        self.assertEqual(client_ip(FakeRequest("1.1.1.1", "6.6.6.6")), "1.1.1.1")

    @override_settings(TRUSTED_PROXY_COUNT=1)
    def test_one_trusted_proxy_uses_the_address_it_appended(self):
        self.assertEqual(client_ip(FakeRequest("10.0.0.2", "6.6.6.6, 203.0.113.9")), "203.0.113.9")


@override_settings(SECURE_SSL_REDIRECT=False)
class RateLimitTests(TestCase):
    def setUp(self):
        cache.clear()
        self.api = APIClient()
        self.tenant = Tenant.objects.create(name="A", slug="a")
        User.objects.create_user("a@a.test", PW, tenant=self.tenant, role="VIEWER")

    def test_login_limit_cannot_be_dodged_with_forged_forwarded_for(self):
        codes = [self.api.post("/api/token/", {"email": "a@a.test", "password": "bad"}, format="json",
                               HTTP_X_FORWARDED_FOR=f"10.0.0.{i}").status_code for i in range(8)]
        self.assertIn(429, codes)

    def test_ingest_limit_is_per_tenant_whatever_the_ip(self):
        with mock.patch.object(TenantIngestThrottle, "THROTTLE_RATES", {"ingest": "3/min"}):
            codes = [self.api.post("/api/security/events/", EVENT, format="json", REMOTE_ADDR=f"9.9.9.{i}",
                                   HTTP_X_API_KEY=self.tenant.plaintext_api_key).status_code for i in range(6)]
        self.assertEqual(codes.count(201), 3)
        self.assertIn(429, codes)


@override_settings(SECURE_SSL_REDIRECT=False)
class AdminLockoutTests(TestCase):
    def setUp(self):
        cache.clear()
        User.objects.create_superuser("root@p.test", PW)

    def _login(self, ip, password):
        return self.client.post("/admin/login/", {"username": "root@p.test", "password": password}, REMOTE_ADDR=ip)

    def test_attacker_cannot_lock_real_admin_out_from_another_ip(self):
        for i in range(10):
            self._login("6.6.6.6", "wrong")
        self.assertEqual(self._login("6.6.6.6", PW).status_code, 429)
        self.assertEqual(self._login("1.2.3.4", PW).status_code, 302)

    def test_ip_locked_after_many_usernames(self):
        for i in range(20):
            self.client.post("/admin/login/", {"username": f"u{i}@x.test", "password": "x"}, REMOTE_ADDR="7.7.7.7")
        self.assertEqual(self._login("7.7.7.7", PW).status_code, 429)


@override_settings(SECURE_SSL_REDIRECT=False)
class HealthAndRedactionTests(TestCase):
    def test_health_ok(self):
        r = self.client.get("/health/")
        self.assertEqual((r.status_code, r.json()), (200, {"status": "ok"}))

    def test_redact_masks_sensitive_keys_at_any_depth(self):
        payload = {"user": "bob", "Password": "p", "headers": {"Authorization": "Bearer x"},
                   "items": [{"api_key": "k", "ok": 1}]}
        self.assertEqual(redact(payload), {"user": "bob", "Password": MASK, "headers": {"Authorization": MASK},
                                           "items": [{"api_key": MASK, "ok": 1}]})

    def test_admin_never_renders_raw_payload(self):
        tenant = Tenant.objects.create(name="A", slug="a")
        event = SecurityEvent.objects.create(tenant=tenant, event_type="x", severity="low", source_ip="1.1.1.1",
                                             payload={"password": "hunter2-secret", "user": "bob"})
        self.client.force_login(User.objects.create_superuser("root@p.test", PW))
        html = self.client.get(f"/admin/security_events/securityevent/{event.id}/change/").content.decode()
        self.assertNotIn("hunter2-secret", html)
        self.assertIn("bob", html)
        self.assertNotIn("payload", SecurityEventAdmin.fields)
