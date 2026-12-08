from datetime import timedelta

import jwt as pyjwt
from django.core.cache import cache
from django.test import override_settings
from rest_framework.test import APITestCase
from rest_framework_simplejwt.tokens import AccessToken, RefreshToken

from tenants.models import Tenant
from users.models import User

from .models import SecurityEvent

EVENTS_URL = "/api/security/events/"
PASSWORD = "a-long-test-password-123"


def bearer(user):
    return {"HTTP_AUTHORIZATION": f"Bearer {RefreshToken.for_user(user).access_token}"}


def api_key(tenant):
    return {"HTTP_X_API_KEY": tenant.plaintext_api_key}


def event_body(**overrides):
    body = {"event_type": "login_failed", "severity": "high", "source_ip": "10.0.0.1", "payload": {"user": "x"}}
    body.update(overrides)
    return body


@override_settings(SECURE_SSL_REDIRECT=False)
class SecurityEventApiTests(APITestCase):
    def setUp(self):
        cache.clear()
        self.acme = Tenant.objects.create(name="Acme", slug="acme")
        self.globex = Tenant.objects.create(name="Globex", slug="globex")
        self.acme_viewer = User.objects.create_user("viewer@acme.test", PASSWORD, tenant=self.acme, role="VIEWER")
        self.globex_admin = User.objects.create_user("admin@globex.test", PASSWORD, tenant=self.globex, role="ADMIN")
        self.acme_event = SecurityEvent.objects.create(tenant=self.acme, event_type="a", severity="low", source_ip="10.0.0.2")
        self.globex_event = SecurityEvent.objects.create(tenant=self.globex, event_type="g", severity="low", source_ip="10.0.0.3")

    def test_api_key_ingests_into_its_own_tenant(self):
        r = self.client.post(EVENTS_URL, event_body(severity="HIGH"), format="json", **api_key(self.acme))
        self.assertEqual(r.status_code, 201, r.content)
        event = SecurityEvent.objects.get(id=r.data["id"])
        self.assertEqual(event.tenant, self.acme)
        self.assertEqual(event.severity, "high")

    def test_client_cannot_choose_the_tenant(self):
        body = event_body(tenant=str(self.globex.id))
        r = self.client.post(EVENTS_URL, body, format="json", **api_key(self.acme))
        self.assertEqual(r.status_code, 201)
        self.assertEqual(SecurityEvent.objects.get(id=r.data["id"]).tenant, self.acme)

    def test_jwt_user_cannot_ingest(self):
        r = self.client.post(EVENTS_URL, event_body(), format="json", **bearer(self.globex_admin))
        self.assertEqual(r.status_code, 403)

    def test_no_credentials_or_bad_key_is_rejected(self):
        self.assertIn(self.client.post(EVENTS_URL, event_body(), format="json").status_code, (401, 403))
        r = self.client.post(EVENTS_URL, event_body(), format="json", HTTP_X_API_KEY="not-a-uuid")
        self.assertIn(r.status_code, (401, 403))

    def test_inactive_tenant_key_is_rejected(self):
        self.acme.is_active = False
        self.acme.save()
        r = self.client.post(EVENTS_URL, event_body(), format="json", **api_key(self.acme))
        self.assertIn(r.status_code, (401, 403))

    def test_invalid_severity_and_oversized_payload_are_rejected(self):
        r = self.client.post(EVENTS_URL, event_body(severity="whatever"), format="json", **api_key(self.acme))
        self.assertEqual(r.status_code, 400)
        with override_settings(SECURITY_EVENT_MAX_PAYLOAD_BYTES=10):
            r = self.client.post(EVENTS_URL, event_body(payload={"k": "x" * 50}), format="json", **api_key(self.acme))
        self.assertEqual(r.status_code, 400)

    def test_user_lists_only_own_tenant_events(self):
        r = self.client.get(EVENTS_URL, **bearer(self.acme_viewer))
        self.assertEqual(r.status_code, 200)
        ids = {row["id"] for row in r.data["results"]}
        self.assertEqual(ids, {str(self.acme_event.id)})

    def test_user_cannot_read_other_tenant_event_by_id(self):
        r = self.client.get(f"{EVENTS_URL}{self.globex_event.id}/", **bearer(self.acme_viewer))
        self.assertEqual(r.status_code, 404)

    def test_api_key_cannot_read_events(self):
        r = self.client.get(EVENTS_URL, **api_key(self.acme))
        self.assertIn(r.status_code, (401, 403))

    def test_user_without_tenant_cannot_read(self):
        loner = User.objects.create_user("loner@test.test", PASSWORD, role="ADMIN")
        r = self.client.get(EVENTS_URL, **bearer(loner))
        self.assertEqual(r.status_code, 403)

    def test_api_key_cannot_widen_a_users_reads_to_another_tenant(self):
        r = self.client.get(EVENTS_URL, **bearer(self.acme_viewer), **api_key(self.globex))
        self.assertEqual({row["id"] for row in r.data["results"]}, {str(self.acme_event.id)})
        r = self.client.get(f"{EVENTS_URL}{self.globex_event.id}/", **bearer(self.acme_viewer), **api_key(self.globex))
        self.assertEqual(r.status_code, 404)

    def test_jwt_cannot_redirect_ingestion_to_users_tenant(self):
        r = self.client.post(EVENTS_URL, event_body(), format="json", **api_key(self.acme), **bearer(self.globex_admin))
        self.assertEqual(r.status_code, 201)
        self.assertEqual(SecurityEvent.objects.get(id=r.data["id"]).tenant, self.acme)

    def test_api_key_is_stored_only_as_a_hash(self):
        stored = Tenant.objects.values_list("api_key_hash", flat=True).get(id=self.acme.id)
        self.assertNotIn(self.acme.plaintext_api_key, stored)
        r = self.client.post(EVENTS_URL, event_body(), format="json", HTTP_X_API_KEY=stored)
        self.assertIn(r.status_code, (401, 403))

    def test_rotated_key_replaces_old_key(self):
        old = self.acme.plaintext_api_key
        self.acme.issue_api_key()
        self.acme.save()
        self.assertIn(self.client.post(EVENTS_URL, event_body(), format="json", HTTP_X_API_KEY=old).status_code, (401, 403))
        self.assertEqual(self.client.post(EVENTS_URL, event_body(), format="json", **api_key(self.acme)).status_code, 201)

    def test_password_change_revokes_existing_tokens(self):
        refresh = RefreshToken.for_user(self.acme_viewer)
        headers = {"HTTP_AUTHORIZATION": f"Bearer {refresh.access_token}"}
        self.acme_viewer.set_password("a-brand-new-password-456")
        self.acme_viewer.save()
        self.assertEqual(self.client.get(EVENTS_URL, **headers).status_code, 401)
        r = self.client.post("/api/token/refresh/", {"refresh": str(refresh)}, format="json")
        self.assertEqual(r.status_code, 401)

    def test_events_cannot_be_updated_or_deleted(self):
        url = f"{EVENTS_URL}{self.acme_event.id}/"
        for creds in (bearer(self.acme_viewer), api_key(self.acme)):
            self.assertIn(self.client.delete(url, **creds).status_code, (401, 403, 405))
            self.assertIn(self.client.patch(url, {"severity": "low"}, format="json", **creds).status_code, (401, 403, 405))
        self.assertTrue(SecurityEvent.objects.filter(id=self.acme_event.id).exists())

    def test_login_is_rate_limited(self):
        statuses = [
            self.client.post("/api/token/", {"email": "viewer@acme.test", "password": "wrong"}, format="json").status_code
            for _ in range(7)
        ]
        self.assertIn(429, statuses)


@override_settings(SECURE_SSL_REDIRECT=False)
class JwtTests(APITestCase):
    def setUp(self):
        cache.clear()
        self.tenant = Tenant.objects.create(name="Acme", slug="acme")
        self.user = User.objects.create_user("analyst@acme.test", PASSWORD, tenant=self.tenant, role="ANALYST")

    def get_events(self, token):
        return self.client.get(EVENTS_URL, HTTP_AUTHORIZATION=f"Bearer {token}")

    def test_missing_token_is_rejected(self):
        self.assertEqual(self.client.get(EVENTS_URL).status_code, 401)

    def test_malformed_token_is_rejected(self):
        self.assertEqual(self.get_events("not-a-jwt").status_code, 401)

    def test_token_signed_with_another_key_is_rejected(self):
        forged = pyjwt.encode(
            {"token_type": "access", "user_id": str(self.user.id), "exp": 9999999999, "jti": "x"},
            "attacker-key",
            algorithm="HS256",
        )
        self.assertEqual(self.get_events(forged).status_code, 401)

    def test_unsigned_token_is_rejected(self):
        unsigned = pyjwt.encode(
            {"token_type": "access", "user_id": str(self.user.id), "exp": 9999999999, "jti": "x"},
            None,
            algorithm="none",
        )
        self.assertEqual(self.get_events(unsigned).status_code, 401)

    def test_expired_token_is_rejected(self):
        token = AccessToken.for_user(self.user)
        token.set_exp(lifetime=-timedelta(seconds=1))
        self.assertEqual(self.get_events(token).status_code, 401)

    def test_refresh_token_cannot_be_used_as_access_token(self):
        self.assertEqual(self.get_events(RefreshToken.for_user(self.user)).status_code, 401)

    def test_deactivated_user_token_is_rejected(self):
        token = AccessToken.for_user(self.user)
        self.user.is_active = False
        self.user.save()
        self.assertEqual(self.get_events(token).status_code, 401)

    def test_login_returns_working_tokens(self):
        r = self.client.post("/api/token/", {"email": "analyst@acme.test", "password": PASSWORD}, format="json")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.get_events(r.data["access"]).status_code, 200)


@override_settings(SECURE_SSL_REDIRECT=False)
class RoleTests(APITestCase):
    def setUp(self):
        cache.clear()
        self.tenant = Tenant.objects.create(name="Acme", slug="acme")
        self.event = SecurityEvent.objects.create(
            tenant=self.tenant, event_type="login_failed", severity="high", source_ip="10.0.0.1", payload={"user": "x"}
        )

    def read_as(self, role):
        user = User.objects.create_user(f"{role or 'none'}@acme.test", PASSWORD, tenant=self.tenant, role=role)
        return self.client.get(EVENTS_URL, **bearer(user))

    def test_admin_and_analyst_see_payloads(self):
        for role in ("ADMIN", "ANALYST"):
            r = self.read_as(role)
            self.assertEqual(r.status_code, 200, role)
            self.assertEqual(r.data["results"][0]["payload"], {"user": "x"}, role)

    def test_viewer_sees_events_without_payloads(self):
        r = self.read_as("VIEWER")
        self.assertEqual(r.status_code, 200)
        self.assertNotIn("payload", r.data["results"][0])
        detail = self.client.get(f"{EVENTS_URL}{self.event.id}/", **bearer(User.objects.get(role="VIEWER")))
        self.assertNotIn("payload", detail.data)

    def test_user_without_a_role_is_denied(self):
        self.assertEqual(self.read_as("").status_code, 403)

    def test_user_with_unknown_role_is_denied(self):
        self.assertEqual(self.read_as("GUEST").status_code, 403)

    def test_no_role_can_ingest_with_a_jwt(self):
        for role in ("ADMIN", "ANALYST", "VIEWER"):
            user = User.objects.create_user(f"w-{role}@acme.test", PASSWORD, tenant=self.tenant, role=role)
            r = self.client.post(EVENTS_URL, event_body(), format="json", **bearer(user))
            self.assertEqual(r.status_code, 403, role)
