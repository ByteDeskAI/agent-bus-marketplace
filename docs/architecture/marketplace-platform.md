---
type: Architecture
title: Marketplace Platform Architecture
description: Serverless Cloudflare architecture for agent-bus.helms.ai/marketplace combining Workers Static Assets, D1, R2, Workflows, Turnstile, and Analytics Engine.
generated:
  at: "2026-12-11"
  stale_after: "2027-06-11"
---

# Marketplace Platform Architecture

`agent-bus-marketplace` runs as an isolated Cloudflare Worker routed at `agent-bus.helms.ai/marketplace*`. Because Cloudflare Zone Routes take precedence over Custom Domains, the Worker handles `/marketplace`, `/marketplace/*`, `/marketplace/api/*`, `/marketplace/webhooks/*`, `/marketplace/index.json*`, `/marketplace/revocations.json*`, and `/marketplace/artifacts/*` without modifying `agent-bus-site` (`/` and `/docs/*`).

## Storage & Distribution

- **Cloudflare D1 (`DB`):** Authoritative SQLite store (`migrations/0001_init.sql`) for contributors, hashed sessions, GitHub App installations, linked repositories, extensions, releases, durable step-by-step security runs, revocations, monotonic index sequences, and audit logs.
- **Cloudflare R2 (`ARTIFACTS`) + Workers Cache:** Stores content-addressed immutable tarballs (`artifacts/<sha256>/<filename>`), extracted manifests/READMEs, and canonical Ed25519-signed `index.json` / `revocations.json` with `ETag` / `If-None-Match` (`304 Not Modified`) edge caching and instant invalidation on publish or revocation.
- **Cloudflare Analytics Engine (`TELEMETRY`):** Records privacy-preserving index poll and artifact download counts without PII or D1 write contention.

See also [Fail-Closed Release Security Pipeline](../security/release-pipeline.md) and [Documentation Index](../index.md).
