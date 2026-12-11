# Agent Bus Extension Marketplace

Published extension catalog, Ed25519-signed index publisher, Cloudflare R2 artifact mirror, contributor portal, and automated 9-step fail-closed release security pipeline for [Agent Bus](https://agent-bus.helms.ai) — deployed live at **`https://agent-bus.helms.ai/marketplace`**.

## Key Endpoints

- **Web Portal:** `https://agent-bus.helms.ai/marketplace`
- **Signed Index:** `https://agent-bus.helms.ai/marketplace/index.json` + `.sig`
- **Signed Revocations:** `https://agent-bus.helms.ai/marketplace/revocations.json` + `.sig`
- **Content-Addressed R2 Mirror:** `https://agent-bus.helms.ai/marketplace/artifacts/<sha256>/<filename>`
- **GitHub App Webhook:** `https://agent-bus.helms.ai/marketplace/webhooks/github`

## Architecture & Stack

- **Cloudflare Workers + Static Assets** mounted on `agent-bus.helms.ai/marketplace*` alongside `agent-bus-site`
- **Cloudflare D1** relational store (contributors, sessions, linked repos, extensions, releases, security runs, revocations, audit log)
- **Cloudflare R2 + Workers Cache** (immutable SHA-256 tarballs + ETag/304 signed index distribution, zero egress)
- **Cloudflare Workflows** (durable 9-step fail-closed release security scanner & auto-deploy pipeline)
- **Cloudflare Analytics Engine** (privacy-preserving install & index telemetry)
- **Cloudflare Turnstile** (fail-closed bot verification on contributor write endpoints)
- **Atomic Design React 19 + Vite UI** powered by `@ryanhelms/tokens` and `@ryanhelms/ui`

## Local Development & Verification

```bash
NODE_AUTH_TOKEN="$(gh auth token)" npm install
npm test
npm run build
```

See [docs/index.md](docs/index.md) for the full OKF 0.2 architecture, schema, and security pipeline documentation.
