# Changelog

All notable changes to `api-atlas` are documented in this file.

## [1.0.0] - 2026-12-14
### Added
- Multi-source REST endpoint discovery across code (Express, Fastify, NestJS, Next.js, FastAPI, Flask, Django/DRF, Spring Boot, Go), OpenAPI/Swagger (JSON & YAML), Postman collections, HAR files, and access logs.
- Path normalization (`/users/:id`, `/users/<int:id>`, `/users/{id}`) and cross-source mismatch detection (`in code but not in spec`, `in spec but not in code`, `auth mismatch`, `observed in traffic but undocumented`).
- History-preserving CSV merge (`endpoints.csv` and `test-cases.csv`) with `Needs retest` change detection, `Removed` tracking, and 5-step overall status precedence.
- Markdown and Mermaid generator producing `README.md`, `hierarchy.md`, `endpoint-map.md`, `dependencies.md`, `catalog.md`, `resources.md`, and `reference.md` with automatic splitting by top-level resource and Mermaid syntax verification.
- Dependency-ordered live HTTP test runner (`run_tests`) with production and shared/staging safety gates, env-var-only secrets, secret redaction, manual case status updates (`update-case`), and runnable script export (`bash`, `pytest`, `node`).
- Dual-package installation support via both `npm` (Node.js 18+) and `pip` (Python 3.9+), plus `.skill` archive packaging and cross-agent installer (`api-atlas install`).
