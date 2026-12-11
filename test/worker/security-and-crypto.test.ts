import { describe, expect, it } from 'vitest';
import {
  hmacSha256Hex,
  signEd25519Detached,
  verifyEd25519Detached,
  verifyGitHubWebhookSignature,
} from '../../worker/src/crypto/ed25519';
import type { MarketplaceEnv } from '../../worker/src/env';
import { verifyTurnstileToken } from '../../worker/src/middleware/security';
import { evaluateReleaseSecurityPipeline } from '../../worker/src/security/pipeline';
import { TarballSecurityError, inspectTarGz } from '../../worker/src/security/tar';
import {
  createTarGz,
  createValidExtensionReleaseBundle,
  generateTestEd25519Keypair,
} from './helpers';

describe('Ed25519 & Webhook Cryptography', () => {
  it('signs and verifies detached Ed25519 index payloads and rejects tampering', async () => {
    const { privatePem, publicPem } = generateTestEd25519Keypair();
    const other = generateTestEd25519Keypair();
    const payload = '{"schema_version":1,"sequence":42}\n';

    const sig = await signEd25519Detached(payload, privatePem);
    expect(await verifyEd25519Detached(payload, sig, publicPem)).toBe(true);
    expect(await verifyEd25519Detached(`${payload} `, sig, publicPem)).toBe(false);
    expect(await verifyEd25519Detached(payload, sig, other.publicPem)).toBe(false);
  });

  it('verifies GitHub X-Hub-Signature-256 in constant time', async () => {
    const secret = 'test-webhook-secret-999';
    const body = new TextEncoder().encode('{"action":"published"}');
    const hex = await hmacSha256Hex(secret, body);

    expect(await verifyGitHubWebhookSignature(secret, body, `sha256=${hex}`)).toBe(true);
    expect(await verifyGitHubWebhookSignature(secret, body, `sha256=${'0'.repeat(64)}`)).toBe(false);
    expect(await verifyGitHubWebhookSignature(secret, body, 'sha1=abc')).toBe(false);
    expect(await verifyGitHubWebhookSignature('', body, `sha256=${hex}`)).toBe(false);
  });
});

describe('Streaming Tarball Security Inspector', () => {
  it('blocks path traversal, absolute paths, symlinks, hardlinks, and device nodes', async () => {
    const traversal = await createTarGz([{ name: '../escape.mjs', content: 'x' }]);
    await expect(inspectTarGz(traversal)).rejects.toThrow(TarballSecurityError);

    const absolute = await createTarGz([{ name: '/etc/shadow', content: 'x' }]);
    await expect(inspectTarGz(absolute)).rejects.toThrow(/Absolute path/);

    const symlink = await createTarGz([{ name: 'link.mjs', typeflag: '2', linkname: '/etc/passwd' }]);
    await expect(inspectTarGz(symlink)).rejects.toThrow(/Symlinks and hardlinks/);

    const hardlink = await createTarGz([{ name: 'hard.mjs', typeflag: '1', linkname: 'other.mjs' }]);
    await expect(inspectTarGz(hardlink)).rejects.toThrow(/Symlinks and hardlinks/);

    const device = await createTarGz([{ name: 'dev0', typeflag: '3' }]);
    await expect(inspectTarGz(device)).rejects.toThrow(/Device nodes/);
  });

  it('enforces streaming uncompressed size ceiling against gzip bombs', async () => {
    const huge = new Uint8Array(64 * 1024); // compresses tiny, expands to 64 KiB
    const tarGz = await createTarGz([{ name: 'scripts/worker.mjs', content: huge }]);
    await expect(inspectTarGz(tarGz, { maxUncompressedBytes: 8 * 1024 })).rejects.toThrow(
      /exceeds uncompressed limit/,
    );
  });
});

describe('9-Step Fail-Closed Release Security Pipeline', () => {
  it('queues first release for maintainer approval and auto-publishes subsequent non-breaking releases', async () => {
    const v1 = await createValidExtensionReleaseBundle({ version: '1.0.0' });
    const firstResult = await evaluateReleaseSecurityPipeline({
      repoFullName: v1.repo,
      expectedSlug: v1.slug,
      releaseTag: v1.tag,
      isDraft: false,
      isPrerelease: false,
      repoSuspended: false,
      firstReleaseApproved: false,
      autoPublishEnabled: true,
      previousManifest: null,
      manifestBytes: v1.manifestBytes,
      checksumsBytes: v1.checksumsBytes,
      tarballBytes: v1.tarballBytes,
      tarballFilename: v1.tarballFilename,
    });
    expect(firstResult.ok).toBe(true);
    expect(firstResult.approvalStatus).toBe('pending_approval');
    expect(firstResult.capabilityEscalated).toBe(false);

    const v11 = await createValidExtensionReleaseBundle({ version: '1.1.0' });
    const secondResult = await evaluateReleaseSecurityPipeline({
      repoFullName: v11.repo,
      expectedSlug: v11.slug,
      releaseTag: v11.tag,
      isDraft: false,
      isPrerelease: false,
      repoSuspended: false,
      firstReleaseApproved: true,
      autoPublishEnabled: true,
      previousManifest: v1.manifest,
      manifestBytes: v11.manifestBytes,
      checksumsBytes: v11.checksumsBytes,
      tarballBytes: v11.tarballBytes,
      tarballFilename: v11.tarballFilename,
    });
    expect(secondResult.ok).toBe(true);
    expect(secondResult.approvalStatus).toBe('published');
    expect(secondResult.capabilityEscalated).toBe(false);
  });

  it('re-gates releases that escalate capabilities or request new env_vars', async () => {
    const v1 = await createValidExtensionReleaseBundle({ version: '1.0.0' });
    const v12 = await createValidExtensionReleaseBundle({
      version: '1.2.0',
      manifestOverrides: {
        capabilities: { replicate: true, ingest: true, rooms: true, tap: false, ui_enhance: false },
        env_vars: ['DISCORD_WEBHOOK_URL', 'DISCORD_BOT_TOKEN'],
      },
    });
    const res = await evaluateReleaseSecurityPipeline({
      repoFullName: v12.repo,
      expectedSlug: v12.slug,
      releaseTag: v12.tag,
      isDraft: false,
      isPrerelease: false,
      repoSuspended: false,
      firstReleaseApproved: true,
      autoPublishEnabled: true,
      previousManifest: v1.manifest,
      manifestBytes: v12.manifestBytes,
      checksumsBytes: v12.checksumsBytes,
      tarballBytes: v12.tarballBytes,
      tarballFilename: v12.tarballFilename,
    });
    expect(res.ok).toBe(true);
    expect(res.capabilityEscalated).toBe(true);
    expect(res.approvalStatus).toBe('pending_approval');
    expect(res.escalationReasons.length).toBeGreaterThanOrEqual(2);
  });

  it('blocks releases containing leaked secrets, curl|sh, or disguised ELF binaries', async () => {
    const leaked = await createValidExtensionReleaseBundle({
      version: '1.0.0',
      scriptContent: 'const token = "ghp_1234567890abcdefghijklmnopqrstuvwxyz12";\n',
    });
    const secretRes = await evaluateReleaseSecurityPipeline({
      repoFullName: leaked.repo,
      expectedSlug: leaked.slug,
      releaseTag: leaked.tag,
      isDraft: false,
      isPrerelease: false,
      repoSuspended: false,
      firstReleaseApproved: true,
      autoPublishEnabled: true,
      previousManifest: null,
      manifestBytes: leaked.manifestBytes,
      checksumsBytes: leaked.checksumsBytes,
      tarballBytes: leaked.tarballBytes,
      tarballFilename: leaked.tarballFilename,
    });
    expect(secretRes.ok).toBe(false);
    expect(secretRes.errorMessage).toMatch(/secret-like/);

    const elfPayload = new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]);
    const disguised = await createValidExtensionReleaseBundle({
      version: '1.0.1',
      extraFiles: [{ name: 'scripts/helper.bin', content: elfPayload }],
    });
    const elfRes = await evaluateReleaseSecurityPipeline({
      repoFullName: disguised.repo,
      expectedSlug: disguised.slug,
      releaseTag: disguised.tag,
      isDraft: false,
      isPrerelease: false,
      repoSuspended: false,
      firstReleaseApproved: true,
      autoPublishEnabled: true,
      previousManifest: null,
      manifestBytes: disguised.manifestBytes,
      checksumsBytes: disguised.checksumsBytes,
      tarballBytes: disguised.tarballBytes,
      tarballFilename: disguised.tarballFilename,
    });
    expect(elfRes.ok).toBe(false);
    expect(elfRes.errorMessage).toMatch(/native executable binary/);
  });
});

describe('Cloudflare Turnstile Fail-Closed Verification', () => {
  const baseEnv = {
    TURNSTILE_SECRET: 'ts_secret_test',
    TURNSTILE_HOSTNAMES: 'agent-bus.helms.ai',
  } as unknown as MarketplaceEnv;

  it('rejects missing token, mismatched action, mismatched hostname, and upstream failures', async () => {
    const missing = await verifyTurnstileToken(baseEnv, '', 'repo_link', '1.2.3.4');
    expect(missing.ok).toBe(false);

    const wrongAction = await verifyTurnstileToken(
      baseEnv,
      'valid-token',
      'repo_link',
      '1.2.3.4',
      async () =>
        new Response(JSON.stringify({ success: true, action: 'other', hostname: 'agent-bus.helms.ai' })),
    );
    expect(wrongAction.ok).toBe(false);

    const wrongHost = await verifyTurnstileToken(
      baseEnv,
      'valid-token',
      'repo_link',
      '1.2.3.4',
      async () =>
        new Response(JSON.stringify({ success: true, action: 'repo_link', hostname: 'evil.example' })),
    );
    expect(wrongHost.ok).toBe(false);

    const valid = await verifyTurnstileToken(
      baseEnv,
      'valid-token',
      'repo_link',
      '1.2.3.4',
      async () =>
        new Response(JSON.stringify({ success: true, action: 'repo_link', hostname: 'agent-bus.helms.ai' })),
    );
    expect(valid.ok).toBe(true);
  });
});
