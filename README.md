# Multi-Tenant Security Events Backend (Django)

This is a production-ready Django REST backend demonstrating *multi-tenant SaaS architecture*, secure tenant isolation, API-key and JWT authentication, and role-based access control.

This project is intentionally backend-only and focuses on *correct system design*, not UI.

---

## Features

- Multi-tenant architecture (shared database, strict tenant isolation)
- Tenant resolution via middleware
- API-key authentication (machine-to-machine)
- JWT authentication (human users)
- Role-based permissions (Admin / Analyst)
- Tenant-scoped querysets
- Django Admin for tenant & user management
- PostgreSQL-ready

---

## Core Concepts

### Tenants
A *Tenant* represents a company or organization.
Each tenant:
- Has a unique API key
- Owns users and security events
- Is fully isolated from other tenants

### Users
- Belong to exactly one tenant
- Authenticate using JWT
- Assigned roles (admin, analyst)
- Permissions enforced at the API level

### Security Events
- Always belong to a tenant
- Created via API
- Queryable only by the owning tenant

---

## Authentication

### 1. Machine Access (API Key)
Used for log ingestion or automated systems.

Header:
    http
X-API-KEY: <tenant_api_key>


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