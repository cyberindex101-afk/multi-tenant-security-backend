# Multi-Tenant Security Events Backend (Django)

[![tests](https://github.com/cyberindex101-afk/multi-tenant-security-backend/actions/workflows/tests.yml/badge.svg)](https://github.com/cyberindex101-afk/multi-tenant-security-backend/actions/workflows/tests.yml)

This is a Django REST backend demonstrating *multi-tenant SaaS architecture*, secure tenant isolation, API-key and JWT authentication, and role-based access control.

This project is intentionally backend-only and focuses on *correct system design*, not UI.

---

## Features

- Multi-tenant architecture (shared database, strict tenant isolation)
- Tenant resolution via middleware
- API-key authentication (machine-to-machine)
- JWT authentication (human users)
- Role-based permissions (Admin / Analyst / Viewer)
- Append-only event store (no update or delete through the API)
- Rate-limited login and ingestion, paginated reads
- Tenant-scoped Django Admin with API key rotation and an audit log
- Tenant-scoped querysets
- Django Admin for tenant & user management
- PostgreSQL-ready

---

## Core Concepts

### Tenants
A *Tenant* represents a company or organization.
Each tenant:
- Has a unique API key, stored only as a SHA-256 hash
- Owns users and security events
- Is fully isolated from other tenants

### Users
- Belong to exactly one tenant
- Authenticate using JWT
- Assigned roles: Admin and Analyst read full events; Viewer reads events without payloads
- Permissions enforced at the API level

### Security Events
- Always belong to a tenant
- Created via API
- Queryable only by the owning tenant

---

## Authentication

### 1. Machine access (API key): ingestion only
Used by log shippers and other automated systems to send events.

```http
POST /api/security/events/
X-API-KEY: <tenant_api_key>
```

The key can only create events, and only for its own tenant. It cannot read, change or delete them, and it is ignored on reads, so a leaked key cannot be used to wipe evidence or, combined with any user account, to read the tenant's data.

Only a SHA-256 hash of each key is stored, so a database leak does not expose working keys. A key is shown once, when the tenant is created or the key is rotated (Tenants → "Rotate API key"), and cannot be recovered afterwards; the admin list shows only its first characters. Rotation revokes the old key immediately and is written to the audit log.

### 2. Human access (JWT): read only
```http
POST /api/token/            {"email": "...", "password": "..."}
GET  /api/security/events/  Authorization: Bearer <access_token>
```

Users see only their own tenant's events. Access tokens last 15 minutes; refresh tokens rotate and old ones are blacklisted. Changing a password, or deactivating the user or their tenant, invalidates their existing tokens.

### 3. Django Admin
- **Platform admins** (superusers) see every tenant; **tenant staff** see only their own tenant and cannot grant staff or superuser rights.
- Events are view-only for everyone, superusers included. A tenant that still has events cannot be deleted; deactivate it instead.
- User and tenant changes, key rotations, and admin logins (successful and failed) are written to a read-only audit log that survives tenant deletion.
- Admin login locks out an IP address + username pair for 15 minutes after 5 failed attempts, and an IP address after 20. There is no lock on a username alone, so nobody can lock the real admin out from elsewhere.
- Event payloads are shown redacted in the admin: values under keys such as `password`, `token` or `secret` are masked.

---

## Running locally

Requires Python 3.12+ and PostgreSQL.

```bash
python -m venv venv
source venv/bin/activate            # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env                # set DJANGO_SECRET_KEY and DATABASE_URL
python manage.py migrate
python manage.py createsuperuser
python manage.py runserver
```

Create a tenant in the Django Admin at `/admin/`; its API key is shown once after saving. Then create users for that tenant with a role.

## Running tests

```bash
python manage.py test
```

The suite covers tenant isolation, API keys, JWT handling, roles, rate limits and the admin. It runs on every push via GitHub Actions against PostgreSQL.

## API examples

Send an event (API key):

```bash
curl -X POST http://localhost:8000/api/security/events/ \
  -H "X-API-KEY: mt_your_tenant_key" \
  -H "Content-Type: application/json" \
  -d '{"event_type": "login_failed", "severity": "high", "source_ip": "203.0.113.7", "payload": {"username": "admin"}}'
```

```json
{"id": "6f1c2e7a-3b0d-4f8e-9a51-2d7c4b8e9f10", "event_type": "login_failed", "severity": "high",
 "source_ip": "203.0.113.7", "payload": {"username": "admin"}, "created_at": "2026-12-08T10:15:00Z"}
```

Log in and read events (JWT):

```bash
curl -X POST http://localhost:8000/api/token/ \
  -H "Content-Type: application/json" \
  -d '{"email": "analyst@acme.com", "password": "..."}'
# -> {"refresh": "...", "access": "..."}

curl http://localhost:8000/api/security/events/ -H "Authorization: Bearer <access>"
```

```json
{"count": 1, "next": null, "previous": null,
 "results": [{"id": "6f1c2e7a-3b0d-4f8e-9a51-2d7c4b8e9f10", "event_type": "login_failed", "severity": "high",
              "source_ip": "203.0.113.7", "payload": {"username": "admin"}, "created_at": "2026-12-08T10:15:00Z"}]}
```

| Request | Response |
|---|---|
| No or invalid API key / token | `401` |
| Role not allowed, or user without an active tenant | `403` |
| Another tenant's event ID | `404` |
| Invalid severity or oversized payload | `400` |
| Too many requests | `429` |

## Screenshots & API Demonstration

This section highlights real, working examples of how this platform ingests, stores, and exposes security events in a *multi-tenant SIEM-style architecture*.  
Each screenshot corresponds to a core system capability.

---

### Sending Security Events via API (Tenant → SIEM)

This screenshot demonstrates a tenant-owned application sending a security event into our platform using a *tenant-scoped API key*.

*What is happening*
- A Python client sends a POST request to /api/security/events/
- Authentication is performed using X-API-KEY
- The event is automatically associated with the correct tenant
- Structured metadata (event type, severity, source IP, payload) is stored

*Why this matters*
This enables external applications, services, or agents to securely push security telemetry into our platform without exposing user credentials.

![POST Security Event](docs/screenshots/api_post_security_event.png)

---

### Reading Security Events via JWT Authentication (Tenant Analyst)

This screenshot shows a tenant user retrieving security events using *JWT authentication*.

*What is happening*
- A JWT access token is used in the Authorization: Bearer header
- The API enforces tenant isolation at the queryset level
- Only events belonging to the authenticated tenant are returned

*Why this matters*
This models how SOC analysts or dashboards securely query security events without risking cross-tenant data exposure.

![GET Security Events](docs/screenshots/api_get_security_event_token.png)

---

### Tenant Management (Admin Panel)

This screenshot displays the Django Admin interface used to manage tenants.

*What is happening*
- Tenants are created and managed centrally
- Each tenant has a unique API key
- Tenants can be activated or deactivated without code changes

*Why this matters*
This provides operational control for onboarding customers, rotating API keys, and disabling compromised tenants.

![Admin Tenants](docs/screenshots/admin_tenants_view.png)

---

### Security Events Monitoring (Admin Panel)

This screenshot shows the admin-level view of all ingested security events.

*What is happening*
- Events are stored with structured fields (event type, severity, source IP, payload, timestamp)
- Admins have cross-tenant visibility
- Regular users remain tenant-scoped

*Why this matters*
This enables auditing, monitoring, and platform-level analysis while preserving strict tenant isolation.

![Admin Security Events](docs/screenshots/admin_security_events_view.png)

---

## What These Screenshots Demonstrate

Together, these examples confirm that the system supports:

- Multi-tenant data isolation
- Secure machine-to-machine ingestion (API keys)
- Secure human access (JWT authentication)
- Centralized security event storage
- Admin-level observability and control

This backend is suitable as a foundation for:
- SIEM platforms
- Security monitoring systems
- SOC tooling
- Centralized logging and alert pipelines
