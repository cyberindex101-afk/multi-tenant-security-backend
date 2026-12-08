from django.contrib.admin.sites import AdminSite
from django.core.cache import cache
from django.test import RequestFactory, TestCase, override_settings

from audit.models import AuditLog
from security_events.admin import SecurityEventAdmin
from security_events.models import SecurityEvent
from tenants.admin import TenantAdmin
from tenants.models import Tenant
from users.admin import UserAdmin
from users.models import User


class AdminTenantScopingTests(TestCase):
    def setUp(self):
        self.site = AdminSite()
        self.acme = Tenant.objects.create(name="Acme", slug="acme")
        self.globex = Tenant.objects.create(name="Globex", slug="globex")
        self.staff = User.objects.create_user("staff@acme.test", "x" * 16, tenant=self.acme, role="ADMIN", is_staff=True)
        self.other = User.objects.create_user("user@globex.test", "x" * 16, tenant=self.globex, role="VIEWER")
        self.root = User.objects.create_superuser("root@platform.test", "x" * 16)
        self.request = RequestFactory().get("/admin/")
        self.request.user = self.staff

    def test_staff_only_sees_own_tenant_users(self):
        qs = UserAdmin(User, self.site).get_queryset(self.request)
        self.assertEqual(list(qs), [self.staff])

    def test_staff_cannot_edit_privilege_fields(self):
        readonly = UserAdmin(User, self.site).get_readonly_fields(self.request, self.staff)
        for field in ("is_superuser", "is_staff", "user_permissions", "groups", "tenant"):
            self.assertIn(field, readonly)

    def test_event_tenant_dropdown_is_scoped(self):
        field = SecurityEvent._meta.get_field("tenant")
        formfield = SecurityEventAdmin(SecurityEvent, self.site).formfield_for_foreignkey(field, self.request)
        self.assertEqual(list(formfield.queryset), [self.acme])

    def test_rotate_api_key_changes_key_and_is_audited(self):
        old_key = self.acme.api_key_hash
        self.request.user = self.root
        self.request._messages = type("M", (), {"add": lambda *a, **k: None})()
        admin = TenantAdmin(Tenant, self.site)
        admin.rotate_api_key(self.request, Tenant.objects.filter(id=self.acme.id))
        self.acme.refresh_from_db()
        self.assertNotEqual(self.acme.api_key_hash, old_key)
        self.assertTrue(AuditLog.objects.filter(tenant=self.acme, action="api_key_rotated").exists())


@override_settings(SECURE_SSL_REDIRECT=False)
class AdminHardeningTests(TestCase):
    def setUp(self):
        cache.clear()
        self.tenant = Tenant.objects.create(name="Acme", slug="acme")
        self.root = User.objects.create_superuser("root@platform.test", "a-long-root-password-1")
        self.user = User.objects.create_user("u@acme.test", "a-long-user-password-1", tenant=self.tenant, role="VIEWER")
        self.event = SecurityEvent.objects.create(tenant=self.tenant, event_type="x", severity="low", source_ip="1.1.1.1")

    def test_superuser_cannot_add_edit_or_delete_events(self):
        self.client.force_login(self.root)
        base = "/admin/security_events/securityevent/"
        self.assertEqual(self.client.get(f"{base}add/").status_code, 403)
        self.client.post(f"{base}{self.event.id}/change/", {"event_type": "tampered", "severity": "low",
                                                           "source_ip": "1.1.1.1", "payload": "{}"})
        self.client.post(f"{base}{self.event.id}/delete/", {"post": "yes"})
        self.event.refresh_from_db()
        self.assertEqual(self.event.event_type, "x")

    def test_admin_changes_are_audited(self):
        self.client.force_login(self.root)
        self.client.post(f"/admin/users/user/{self.user.id}/change/", {
            "email": self.user.email, "tenant": str(self.tenant.id), "role": "ADMIN",
            "is_active": "on", "is_superuser": "on"})
        self.client.post(f"/admin/tenants/tenant/{self.tenant.id}/change/", {"name": "Acme", "slug": "acme"})
        actions = set(AuditLog.objects.values_list("action", flat=True))
        self.assertIn("user_changed", actions)
        self.assertIn("tenant_changed", actions)
        entry = AuditLog.objects.get(action="user_changed")
        self.assertEqual(entry.actor, self.root)
        self.assertEqual(entry.metadata["fields"]["is_superuser"], "True")

    def test_tenant_with_events_cannot_be_deleted(self):
        self.client.force_login(self.root)
        self.client.post(f"/admin/tenants/tenant/{self.tenant.id}/delete/", {"post": "yes"})
        self.assertTrue(Tenant.objects.filter(id=self.tenant.id).exists())

    def test_audit_log_survives_tenant_deletion(self):
        empty = Tenant.objects.create(name="Empty", slug="empty")
        self.client.force_login(self.root)
        self.client.post(f"/admin/tenants/tenant/{empty.id}/delete/", {"post": "yes"})
        self.assertFalse(Tenant.objects.filter(id=empty.id).exists())
        entry = AuditLog.objects.get(action="tenant_deleted")
        self.assertEqual(entry.metadata["tenant_id"], str(empty.id))

    def test_admin_login_locks_out_after_repeated_failures(self):
        for _ in range(5):
            self.client.post("/admin/login/", {"username": "root@platform.test", "password": "wrong"})
        r = self.client.post("/admin/login/", {"username": "root@platform.test", "password": "a-long-root-password-1"})
        self.assertEqual(r.status_code, 429)
        self.assertTrue(AuditLog.objects.filter(action="admin_login_failed").exists())

    def test_successful_admin_login_is_audited(self):
        r = self.client.post("/admin/login/", {"username": "root@platform.test", "password": "a-long-root-password-1"})
        self.assertEqual(r.status_code, 302)
        self.assertTrue(AuditLog.objects.filter(action="admin_login", actor=self.root).exists())

    def test_new_tenant_key_shown_once_and_not_stored(self):
        self.client.force_login(self.root)
        r = self.client.post("/admin/tenants/tenant/add/", {"name": "Globex", "slug": "globex", "is_active": "on"},
                             follow=True)
        tenant = Tenant.objects.get(slug="globex")
        shown = [str(m) for m in r.context["messages"]]
        self.assertTrue(any("mt_" in m for m in shown))
        key = next(m for m in shown if "mt_" in m).split("mt_", 1)[1].split(" ")[0]
        self.assertNotIn(key, tenant.api_key_hash)
