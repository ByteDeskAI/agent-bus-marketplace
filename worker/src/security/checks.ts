/**
 * GoF Strategy security checks mirroring Go internal/extensions/packages.go invariants
 * plus secret scanning, dangerous pattern detection, and capability-escalation auditing.
 */

import {
  MARKETPLACE_CATEGORY_IDS,
  type ExtensionManifest,
  type SecurityCheckStepResult,
} from '../../../shared/contracts';
import { sha256Hex } from '../crypto/ed25519';
import { type InspectedTarball, validateSafeRelPath } from './tar';

const EXT_NAME_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;
const GITHUB_REPO_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const RELEASE_TAG_RE = /^[A-Za-z0-9._+-]{1,128}$/;
const SEMVER_RE = /^v?(\d+)\.(\d+)\.(\d+)(?:[-+][A-Za-z0-9._-]+)?$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const ENV_VAR_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

const SCRIPT_INTERPRETERS = new Set(['node', 'python', 'python3', 'deno', 'bun', 'ruby', 'perl', 'sh', 'bash']);

export interface SecretFinding {
  readonly file: string;
  readonly rule: string;
  readonly line: number;
}

const SECRET_RULES: readonly { readonly name: string; readonly re: RegExp }[] = [
  { name: 'github_pat', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b/ },
  { name: 'github_fine_grained_pat', re: /\bgithub_pat_[A-Za-z0-9_]{40,}\b/ },
  { name: 'aws_access_key', re: /\bAKIA[0-9A-Z]{16}\b/ },
  { name: 'private_key_pem', re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/ },
  { name: 'slack_token', re: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/ },
  { name: 'openai_or_stripe_secret', re: /\bsk-(?:live|test|proj)-[A-Za-z0-9_-]{20,}\b/ },
  { name: 'nats_seed', re: /\bS[AUO][A-Z2-7]{54}\b/ },
  { name: 'personal_mac_path', re: /\/Users\/[A-Za-z0-9._-]+\// },
];

const DANGEROUS_PATTERNS: readonly { readonly name: string; readonly re: RegExp; readonly severity: 'fail' | 'warn' }[] = [
  { name: 'curl_pipe_shell', re: /\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sh|bash|zsh)\b/, severity: 'fail' },
  { name: 'rm_rf_root', re: /\brm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+\/(?:\s|$)/, severity: 'fail' },
  { name: 'dynamic_eval', re: /\b(?:eval|new\s+Function)\s*\(/, severity: 'warn' },
];

export function parseSemver(ver: string): [number, number, number] | null {
  const m = SEMVER_RE.exec(ver.trim());
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

export function compareSemverDesc(a: string, b: string): number {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return b.localeCompare(a);
  if (pa[0] !== pb[0]) return pb[0] - pa[0];
  if (pa[1] !== pb[1]) return pb[1] - pa[1];
  return pb[2] - pa[2];
}

export function validateExtensionManifest(
  raw: unknown,
  expectedRepo: string,
  expectedTag: string,
  expectedSlug?: string,
): { ok: true; manifest: ExtensionManifest } | { ok: false; errors: string[] } {
  const errors: string[] = [];
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, errors: ['extension.json must be a JSON object'] };
  }
  const m = raw as Record<string, unknown>;

  if (m['schema_version'] !== 1 && m['schema_version'] !== 2) {
    errors.push('schema_version must be 1 or 2');
  }
  if (m['protocol_version'] !== 1) {
    errors.push('protocol_version must be 1');
  }
  const name = typeof m['name'] === 'string' ? m['name'].trim() : '';
  if (!EXT_NAME_RE.test(name)) {
    errors.push(`name "${name}" must match ^[a-z0-9][a-z0-9-]{0,31}$`);
  }
  if (expectedSlug && name && name.toLowerCase() !== expectedSlug.toLowerCase()) {
    errors.push(`manifest name "${name}" does not match linked marketplace slug "${expectedSlug}"`);
  }

  const version = typeof m['version'] === 'string' ? m['version'].trim() : '';
  if (!parseSemver(version)) {
    errors.push(`version "${version}" must be valid semantic version`);
  }

  const repo = typeof m['repository'] === 'string' ? m['repository'].trim() : '';
  if (!GITHUB_REPO_RE.test(repo) || repo.includes('..')) {
    errors.push(`repository "${repo}" must be owner/repo`);
  } else if (repo.toLowerCase() !== expectedRepo.toLowerCase()) {
    errors.push(`manifest repository "${repo}" must match linked repo "${expectedRepo}"`);
  }

  const releaseTag = typeof m['release_tag'] === 'string' ? m['release_tag'].trim() : '';
  if (!RELEASE_TAG_RE.test(releaseTag)) {
    errors.push(`release_tag "${releaseTag}" is invalid`);
  } else if (releaseTag !== expectedTag) {
    errors.push(`manifest release_tag "${releaseTag}" does not match GitHub release tag "${expectedTag}"`);
  }

  if (m['type'] !== 'subprocess') {
    errors.push('type must be "subprocess"');
  }

  const defaultMode = m['default_mode'];
  if (defaultMode !== 'replicate' && defaultMode !== 'bridge' && defaultMode !== 'tap') {
    errors.push('default_mode must be one of replicate | bridge | tap');
  }

  // Runtime validation
  const runtime = m['runtime'] as Record<string, unknown> | undefined;
  if (!runtime || typeof runtime !== 'object') {
    errors.push('runtime object is required');
  } else {
    const kind = runtime['kind'] ?? 'subprocess';
    if (kind !== 'subprocess' && kind !== 'wasm' && kind !== 'oci') {
      errors.push('runtime.kind must be subprocess | wasm | oci');
    }
    const ipc = runtime['ipc'] ?? 'stdio';
    if (ipc !== 'stdio' && ipc !== 'uds') {
      errors.push('runtime.ipc must be stdio | uds');
    }
    if (kind === 'subprocess') {
      const cmd = typeof runtime['command'] === 'string' ? runtime['command'].trim() : '';
      const entry = typeof runtime['entrypoint'] === 'string' ? runtime['entrypoint'].trim() : '';
      if (!cmd) errors.push('runtime.command is required for subprocess runtime');
      if (!entry) {
        errors.push('runtime.entrypoint is required for subprocess runtime');
      } else {
        try {
          validateSafeRelPath(entry);
        } catch (err) {
          errors.push(`runtime.entrypoint invalid: ${err instanceof Error ? err.message : String(err)}`);
        }
      }
    }
  }

  // Capabilities validation
  const caps = m['capabilities'] as Record<string, unknown> | undefined;
  if (!caps || typeof caps !== 'object') {
    errors.push('capabilities object is required');
  } else {
    for (const k of ['replicate', 'ingest', 'rooms', 'tap', 'ui_enhance']) {
      if (typeof caps[k] !== 'boolean') {
        errors.push(`capabilities.${k} must be a boolean`);
      }
    }
  }

  // Env vars validation (names only, never secrets)
  if (m['env_vars'] !== undefined) {
    if (!Array.isArray(m['env_vars'])) {
      errors.push('env_vars must be an array of variable names');
    } else {
      for (const v of m['env_vars']) {
        if (typeof v !== 'string' || !ENV_VAR_RE.test(v)) {
          errors.push(`invalid env_vars entry "${String(v)}"`);
        }
      }
    }
  }

  // Supervision validation (optional v2)
  if (m['supervision'] !== undefined && m['supervision'] !== null) {
    const sup = m['supervision'] as Record<string, unknown>;
    if (typeof sup !== 'object' || Array.isArray(sup)) {
      errors.push('supervision must be an object');
    } else {
      const rp = sup['restart_policy'];
      if (rp !== undefined && !['permanent', 'transient', 'on-failure', 'never'].includes(String(rp))) {
        errors.push(`invalid supervision.restart_policy "${String(rp)}"`);
      }
      const net = sup['network'];
      if (net !== undefined && net !== 'default' && net !== 'none') {
        errors.push(`invalid supervision.network "${String(net)}"`);
      }
    }
  }

  // Optional category check
  if (typeof m['category'] === 'string' && m['category'].trim() !== '') {
    if (!MARKETPLACE_CATEGORY_IDS.has(m['category'].trim())) {
      errors.push(`unknown category "${m['category']}"`);
    }
  }

  // Artifact validation
  const artifact = m['artifact'] as Record<string, unknown> | undefined;
  if (!artifact || typeof artifact !== 'object') {
    errors.push('artifact object is required');
  } else {
    const fn = typeof artifact['filename'] === 'string' ? artifact['filename'].trim() : '';
    if (!fn || !fn.endsWith('.tar.gz') || fn.includes('/') || fn.includes('..')) {
      errors.push(`artifact.filename "${fn}" must be a flat .tar.gz filename`);
    }
    if (typeof artifact['sha256'] !== 'string' || !SHA256_RE.test(artifact['sha256'])) {
      errors.push('artifact.sha256 must be 64-char lowercase hex');
    }
    if (
      typeof artifact['entrypoint_sha256'] !== 'string' ||
      !SHA256_RE.test(artifact['entrypoint_sha256'])
    ) {
      errors.push('artifact.entrypoint_sha256 must be 64-char lowercase hex');
    }
    if (artifact['files_sha256'] !== undefined) {
      const fm = artifact['files_sha256'];
      if (!fm || typeof fm !== 'object' || Array.isArray(fm)) {
        errors.push('artifact.files_sha256 must be a map of path -> sha256');
      } else {
        for (const [rel, hash] of Object.entries(fm as Record<string, unknown>)) {
          try {
            validateSafeRelPath(rel);
          } catch {
            errors.push(`artifact.files_sha256 contains unsafe path "${rel}"`);
          }
          if (typeof hash !== 'string' || !SHA256_RE.test(hash)) {
            errors.push(`artifact.files_sha256["${rel}"] must be 64-char lowercase hex`);
          }
        }
      }
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }
  return { ok: true, manifest: m as unknown as ExtensionManifest };
}

export function parseChecksumsTxt(text: string): Map<string, string> {
  const map = new Map<string, string>();
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const match = /^([0-9a-fA-F]{64})\s+\*?(.+)$/.exec(line);
    if (!match) continue;
    const hash = match[1]!.toLowerCase();
    const filename = match[2]!.trim().replace(/^\.\//, '');
    map.set(filename, hash);
  }
  return map;
}

export async function verifyChecksums(
  checksumsText: string,
  manifestBytes: Uint8Array,
  tarballBytes: Uint8Array,
  tarballFilename: string,
  manifestArtifactSha256: string,
): Promise<{ ok: true; tarballSha256: string; manifestSha256: string } | { ok: false; error: string }> {
  const parsed = parseChecksumsTxt(checksumsText);
  const expectedManifest = parsed.get('extension.json');
  const expectedTarball = parsed.get(tarballFilename);
  if (!expectedManifest) {
    return { ok: false, error: 'checksums.txt is missing an entry for extension.json' };
  }
  if (!expectedTarball) {
    return { ok: false, error: `checksums.txt is missing an entry for ${tarballFilename}` };
  }

  const [actualManifest, actualTarball] = await Promise.all([
    sha256Hex(manifestBytes),
    sha256Hex(tarballBytes),
  ]);

  if (actualManifest !== expectedManifest) {
    return { ok: false, error: 'extension.json SHA-256 does not match checksums.txt' };
  }
  if (actualTarball !== expectedTarball) {
    return { ok: false, error: `${tarballFilename} SHA-256 does not match checksums.txt` };
  }
  if (actualTarball !== manifestArtifactSha256.toLowerCase()) {
    return { ok: false, error: 'Tarball SHA-256 does not match extension.json artifact.sha256' };
  }

  return { ok: true, tarballSha256: actualTarball, manifestSha256: actualManifest };
}

export function verifyTarballEntriesAgainstManifest(
  inspected: InspectedTarball,
  manifest: ExtensionManifest,
): { ok: true; warnings: string[] } | { ok: false; errors: string[] } {
  const errors: string[] = [];
  const warnings: string[] = [];

  const entrypoint = manifest.runtime.entrypoint ? validateSafeRelPath(manifest.runtime.entrypoint) : '';
  if (entrypoint) {
    const entryFile = inspected.files.get(entrypoint);
    if (!entryFile) {
      errors.push(`Declared runtime.entrypoint "${entrypoint}" not found inside tarball`);
    } else if (entryFile.sha256 !== manifest.artifact.entrypoint_sha256.toLowerCase()) {
      errors.push(
        `Entrypoint "${entrypoint}" SHA-256 mismatch (expected ${manifest.artifact.entrypoint_sha256}, got ${entryFile.sha256})`,
      );
    }
  }

  if (manifest.artifact.files_sha256) {
    for (const [relRaw, expectedHash] of Object.entries(manifest.artifact.files_sha256)) {
      const rel = validateSafeRelPath(relRaw);
      const found = inspected.files.get(rel);
      if (!found) {
        errors.push(`Declared artifact.files_sha256 file "${rel}" missing from tarball`);
      } else if (found.sha256 !== expectedHash.toLowerCase()) {
        errors.push(`File "${rel}" SHA-256 mismatch`);
      }
    }
  }

  // Flag unexpected native executable binaries inside script-interpreter extensions
  const cmdBase = (manifest.runtime.command || '').split('/').pop()?.toLowerCase() ?? '';
  if (SCRIPT_INTERPRETERS.has(cmdBase)) {
    for (const file of inspected.files.values()) {
      if (file.isBinaryHeader) {
        errors.push(
          `Unexpected native executable binary "${file.path}" inside "${cmdBase}" script extension`,
        );
      }
    }
  }

  if (!inspected.readmeMarkdown) {
    warnings.push('Archive does not bundle README.md; marketplace detail page will show summary only.');
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }
  return { ok: true, warnings };
}

export function scanArchiveContents(inspected: InspectedTarball): {
  readonly secrets: SecretFinding[];
  readonly dangerousFails: SecretFinding[];
  readonly warnings: SecretFinding[];
} {
  const secrets: SecretFinding[] = [];
  const dangerousFails: SecretFinding[] = [];
  const warnings: SecretFinding[] = [];

  for (const file of inspected.files.values()) {
    if (!file.textSample) continue;
    const lines = file.textSample.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]!;
      for (const rule of SECRET_RULES) {
        if (rule.re.test(line)) {
          secrets.push({ file: file.path, rule: rule.name, line: i + 1 });
        }
      }
      for (const pat of DANGEROUS_PATTERNS) {
        if (pat.re.test(line)) {
          const finding: SecretFinding = { file: file.path, rule: pat.name, line: i + 1 };
          if (pat.severity === 'fail') dangerousFails.push(finding);
          else warnings.push(finding);
        }
      }
    }
  }

  return { secrets, dangerousFails, warnings };
}

export async function computeCapabilitiesHash(manifest: ExtensionManifest): Promise<string> {
  const canonical = {
    capabilities: {
      ingest: Boolean(manifest.capabilities.ingest),
      replicate: Boolean(manifest.capabilities.replicate),
      rooms: Boolean(manifest.capabilities.rooms),
      tap: Boolean(manifest.capabilities.tap),
      ui_enhance: Boolean(manifest.capabilities.ui_enhance),
    },
    default_mode: manifest.default_mode,
    env_vars: [...(manifest.env_vars ?? [])].sort(),
    network: manifest.supervision?.network ?? 'default',
    runtime_kind: manifest.runtime.kind ?? 'subprocess',
  };
  return sha256Hex(JSON.stringify(canonical));
}

export async function auditCapabilityEscalation(
  previousManifest: ExtensionManifest | null,
  nextManifest: ExtensionManifest,
): Promise<{
  readonly capabilitiesHash: string;
  readonly escalated: boolean;
  readonly reasons: string[];
}> {
  const capabilitiesHash = await computeCapabilitiesHash(nextManifest);
  if (!previousManifest) {
    return { capabilitiesHash, escalated: false, reasons: [] };
  }

  const reasons: string[] = [];
  const prevSemver = parseSemver(previousManifest.version);
  const nextSemver = parseSemver(nextManifest.version);
  if (prevSemver && nextSemver && nextSemver[0] > prevSemver[0]) {
    reasons.push(`Major version bump (${previousManifest.version} -> ${nextManifest.version})`);
  }

  if (!previousManifest.capabilities.ingest && nextManifest.capabilities.ingest) {
    reasons.push('New capability requested: ingest (can publish messages onto NATS backbone)');
  }
  if (!previousManifest.capabilities.ui_enhance && nextManifest.capabilities.ui_enhance) {
    reasons.push('New capability requested: ui_enhance');
  }

  const prevNet = previousManifest.supervision?.network ?? 'default';
  const nextNet = nextManifest.supervision?.network ?? 'default';
  if (prevNet === 'none' && nextNet !== 'none') {
    reasons.push(`Network access widened (${prevNet} -> ${nextNet})`);
  }

  const prevKind = previousManifest.runtime.kind ?? 'subprocess';
  const nextKind = nextManifest.runtime.kind ?? 'subprocess';
  if (prevKind !== nextKind) {
    reasons.push(`Runtime driver changed (${prevKind} -> ${nextKind})`);
  }

  const prevEnv = new Set(previousManifest.env_vars ?? []);
  const addedEnv = (nextManifest.env_vars ?? []).filter((v) => !prevEnv.has(v));
  if (addedEnv.length > 0) {
    reasons.push(`New environment variables requested: ${addedEnv.join(', ')}`);
  }

  return {
    capabilitiesHash,
    escalated: reasons.length > 0,
    reasons,
  };
}

export function makeStep(
  stepIndex: number,
  key: string,
  label: string,
  status: SecurityCheckStepResult['status'],
  startedAtMs: number,
  summary: string,
  details?: Readonly<Record<string, unknown>>,
): SecurityCheckStepResult {
  return {
    step_index: stepIndex,
    key,
    label,
    status,
    duration_ms: Math.max(0, Date.now() - startedAtMs),
    summary,
    ...(details ? { details } : {}),
  };
}
