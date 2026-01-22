# Multi-Tenant Security Events Backend (Django)

A production-ready Django REST backend demonstrating *multi-tenant SaaS architecture*, secure tenant isolation, API-key and JWT authentication, and role-based access control.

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