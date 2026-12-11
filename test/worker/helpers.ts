/**
 * Test harness utilities:
 * - Real SQLite-backed D1Database adapter (runs actual migrations/0001_init.sql via Node 24 node:sqlite!)
 * - In-memory R2Bucket faithful to Cloudflare R2 semantics
 * - POSIX ustar `.tar.gz` generator supporting adversarial security fixtures
 * - Deterministic Ed25519 keypair factory
 */

import { generateKeyPairSync } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import type { ExtensionManifest } from '../../shared/contracts';
import { sha256Hex } from '../../worker/src/crypto/ed25519';

export interface TarEntrySpec {
  readonly name: string;
  readonly content?: Uint8Array | string;
  readonly typeflag?: string; // '0' regular, '2' symlink, '1' hardlink, '5' dir, '3' char dev
  readonly linkname?: string;
  readonly mode?: number;
}

function writeOctal(buf: Uint8Array, offset: number, length: number, value: number): void {
  const str = value.toString(8).padStart(length - 1, '0');
  for (let i = 0; i < str.length && i < length - 1; i++) {
    buf[offset + i] = str.charCodeAt(i);
  }
  buf[offset + length - 1] = 0;
}

function writeString(buf: Uint8Array, offset: number, length: number, value: string): void {
  const bytes = new TextEncoder().encode(value);
  for (let i = 0; i < bytes.length && i < length; i++) {
    buf[offset + i] = bytes[i]!;
  }
}

export async function createTarGz(entries: readonly TarEntrySpec[]): Promise<Uint8Array> {
  const blocks: Uint8Array[] = [];
  for (const entry of entries) {
    const contentBytes =
      entry.content === undefined
        ? new Uint8Array(0)
        : typeof entry.content === 'string'
          ? new TextEncoder().encode(entry.content)
          : entry.content;

    const header = new Uint8Array(512);
    writeString(header, 0, 100, entry.name);
    writeOctal(header, 100, 8, entry.mode ?? 0o644);
    writeOctal(header, 108, 8, 0);
    writeOctal(header, 116, 8, 0);
    writeOctal(header, 124, 12, contentBytes.byteLength);
    writeOctal(header, 136, 12, Math.floor(Date.now() / 1000));
    // Checksum field filled with spaces during computation
    for (let i = 148; i < 156; i++) header[i] = 32;
    header[156] = (entry.typeflag ?? '0').charCodeAt(0);
    if (entry.linkname) writeString(header, 157, 100, entry.linkname);
    writeString(header, 257, 6, 'ustar\0');
    writeString(header, 263, 2, '00');

    let sum = 0;
    for (let i = 0; i < 512; i++) sum += header[i]!;
    writeOctal(header, 148, 7, sum);
    header[155] = 32;

    blocks.push(header);
    if (contentBytes.byteLength > 0) {
      const paddedLen = Math.ceil(contentBytes.byteLength / 512) * 512;
      const padded = new Uint8Array(paddedLen);
      padded.set(contentBytes);
      blocks.push(padded);
    }
  }
  // Two 512-byte zero EOF blocks
  blocks.push(new Uint8Array(1024));

  const totalLen = blocks.reduce((acc, b) => acc + b.byteLength, 0);
  const tar = new Uint8Array(totalLen);
  let pos = 0;
  for (const b of blocks) {
    tar.set(b, pos);
    pos += b.byteLength;
  }

  const cs = new CompressionStream('gzip');
  const writer = cs.writable.getWriter();
  await writer.write(tar);
  await writer.close();
  const out = await new Response(cs.readable).arrayBuffer();
  return new Uint8Array(out);
}

export async function createValidExtensionReleaseBundle(opts?: {
  slug?: string;
  repo?: string;
  version?: string;
  tag?: string;
  scriptContent?: string;
  extraFiles?: readonly TarEntrySpec[];
  manifestOverrides?: Partial<ExtensionManifest>;
}) {
  const slug = opts?.slug ?? 'discord-bridge';
  const repo = opts?.repo ?? 'ryanhelms/agent-bus-ext-discord';
  const version = opts?.version ?? '1.0.0';
  const tag = opts?.tag ?? `v${version}`;
  const scriptContent =
    opts?.scriptContent ??
    '#!/usr/bin/env node\nconsole.log(JSON.stringify({ ok: true }));\n';
  const readme = `# ${slug}\n\nVerified Agent Bus extension (${version}).\n`;
  const changelog = `## ${tag}\n\n- Initial release.\n`;

  const tarBytes = await createTarGz([
    { name: 'scripts/worker.mjs', content: scriptContent },
    { name: 'README.md', content: readme },
    { name: 'CHANGELOG.md', content: changelog },
    ...(opts?.extraFiles ?? []),
  ]);

  const tarballFilename = `${slug}-${tag}.tar.gz`;
  const [tarballSha, entrypointSha] = await Promise.all([
    sha256Hex(tarBytes),
    sha256Hex(scriptContent),
  ]);

  const manifest: ExtensionManifest = {
    schema_version: 2,
    name: slug,
    display_name: 'Discord Bridge',
    summary: 'Bidirectional NATS JetStream to Discord bridge extension.',
    category: 'messaging-bridges',
    tags: ['discord', 'bridge'],
    license: 'MIT',
    version,
    protocol_version: 1,
    repository: repo,
    release_tag: tag,
    type: 'subprocess',
    default_mode: 'replicate',
    runtime: {
      kind: 'subprocess',
      command: 'node',
      min_version: '22.18.0',
      entrypoint: 'scripts/worker.mjs',
      ipc: 'stdio',
    },
    capabilities: {
      replicate: true,
      ingest: false,
      rooms: true,
      tap: false,
      ui_enhance: false,
    },
    env_vars: ['DISCORD_WEBHOOK_URL'],
    supervision: {
      restart_policy: 'transient',
      network: 'default',
    },
    artifact: {
      filename: tarballFilename,
      sha256: tarballSha,
      entrypoint_sha256: entrypointSha,
      files_sha256: {
        'scripts/worker.mjs': entrypointSha,
      },
    },
    ...opts?.manifestOverrides,
  };

  const manifestBytes = new TextEncoder().encode(`${JSON.stringify(manifest, null, 2)}\n`);
  const manifestSha = await sha256Hex(manifestBytes);
  const checksumsText = `${manifestSha}  extension.json\n${tarballSha}  ${tarballFilename}\n`;
  const checksumsBytes = new TextEncoder().encode(checksumsText);

  return {
    slug,
    repo,
    version,
    tag,
    tarballFilename,
    tarballSha,
    entrypointSha,
    manifest,
    manifestBytes,
    checksumsBytes,
    tarballBytes: tarBytes,
  };
}

export function generateTestEd25519Keypair(): { privatePem: string; publicPem: string } {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return {
    privatePem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    publicPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
  };
}

/** Real SQLite-backed D1Database implementation for high-fidelity Worker tests. */
export function createSqliteD1(): D1Database {
  const sqlite = new DatabaseSync(':memory:');
  const migrationSql = readFileSync(resolve(process.cwd(), 'migrations/0001_init.sql'), 'utf8');
  sqlite.exec(migrationSql);

  const makeStmt = (sql: string, bound: SQLInputValue[] = []): D1PreparedStatement => ({
    bind(...values: unknown[]) {
      return makeStmt(sql, values as SQLInputValue[]);
    },
    async first<T = unknown>(colName?: string): Promise<T | null> {
      const stmt = sqlite.prepare(sql);
      const row = stmt.get(...bound) as Record<string, unknown> | undefined;
      if (!row) return null;
      if (colName) return (row[colName] ?? null) as T;
      return row as T;
    },
    async run<T = Record<string, unknown>>(): Promise<D1Result<T>> {
      const stmt = sqlite.prepare(sql);
      const res = stmt.run(...bound);
      return {
        results: [] as T[],
        success: true,
        meta: {
          duration: 0,
          size_after: 0,
          rows_read: 0,
          rows_written: Number(res.changes),
          last_row_id: Number(res.lastInsertRowid),
          changed_db: Number(res.changes) > 0,
          changes: Number(res.changes),
        },
      };
    },
    async all<T = Record<string, unknown>>(): Promise<D1Result<T>> {
      const stmt = sqlite.prepare(sql);
      const rows = stmt.all(...bound) as T[];
      return {
        results: rows,
        success: true,
        meta: {
          duration: 0,
          size_after: 0,
          rows_read: rows.length,
          rows_written: 0,
          last_row_id: 0,
          changed_db: false,
          changes: 0,
        },
      };
    },
    async raw() {
      const stmt = sqlite.prepare(sql);
      return stmt.all(...bound).map((r) => Object.values(r as Record<string, unknown>));
    },
  } as unknown as D1PreparedStatement);

  return {
    prepare(query: string) {
      return makeStmt(query);
    },
    async dump(): Promise<ArrayBuffer> {
      return new ArrayBuffer(0);
    },
    async batch<T = unknown>(statements: D1PreparedStatement[]): Promise<D1Result<T>[]> {
      const out: D1Result<T>[] = [];
      for (const s of statements) {
        out.push(await s.all<T>());
      }
      return out;
    },
    async exec(query: string): Promise<D1ExecResult> {
      sqlite.exec(query);
      return { count: 1, duration: 0 };
    },
    withSession() {
      throw new Error('withSession not used in tests');
    },
  } as unknown as D1Database;
}

interface StoredR2Entry {
  bytes: Uint8Array;
  httpMetadata?: R2HTTPMetadata;
  customMetadata?: Record<string, string>;
  etag: string;
}

export function createMemoryR2(): R2Bucket & { readonly store: Map<string, StoredR2Entry> } {
  const store = new Map<string, StoredR2Entry>();

  const toObj = (key: string, entry: StoredR2Entry): R2ObjectBody => {
    const bodyBytes = entry.bytes;
    return {
      key,
      version: '1',
      size: bodyBytes.byteLength,
      etag: entry.etag,
      httpEtag: `"${entry.etag}"`,
      checksums: { toJSON: () => ({}) },
      uploaded: new Date(),
      httpMetadata: entry.httpMetadata ?? {},
      customMetadata: entry.customMetadata ?? {},
      storageClass: 'Standard',
      writeHttpMetadata() {},
      body: new ReadableStream<Uint8Array>({
        start(c) {
          c.enqueue(bodyBytes);
          c.close();
        },
      }),
      bodyUsed: false,
      async arrayBuffer() {
        return bodyBytes.slice().buffer;
      },
      async bytes() {
        return bodyBytes.slice();
      },
      async text() {
        return new TextDecoder().decode(bodyBytes);
      },
      async json<T>() {
        return JSON.parse(new TextDecoder().decode(bodyBytes)) as T;
      },
      async blob() {
        return new Blob([bodyBytes.slice().buffer]);
      },
    } as unknown as R2ObjectBody;
  };

  return {
    store,
    async head(key: string) {
      const entry = store.get(key);
      return entry ? toObj(key, entry) : null;
    },
    async get(key: string) {
      const entry = store.get(key);
      return entry ? toObj(key, entry) : null;
    },
    async put(key: string, value: unknown, options?: R2PutOptions) {
      let bytes: Uint8Array;
      if (typeof value === 'string') {
        bytes = new TextEncoder().encode(value);
      } else if (value instanceof Uint8Array) {
        bytes = value.slice();
      } else if (value instanceof ArrayBuffer) {
        bytes = new Uint8Array(value).slice();
      } else {
        bytes = new Uint8Array(0);
      }
      const etag = await sha256Hex(bytes);
      const entry: StoredR2Entry = {
        bytes,
        httpMetadata: options?.httpMetadata as R2HTTPMetadata | undefined,
        customMetadata: options?.customMetadata,
        etag,
      };
      store.set(key, entry);
      return toObj(key, entry);
    },
    async delete(keys: string | string[]) {
      const list = Array.isArray(keys) ? keys : [keys];
      for (const k of list) store.delete(k);
    },
    async list() {
      return { objects: [], truncated: false, delimitedPrefixes: [] };
    },
    createMultipartUpload() {
      throw new Error('not implemented');
    },
    resumeMultipartUpload() {
      throw new Error('not implemented');
    },
  } as unknown as R2Bucket & { readonly store: Map<string, StoredR2Entry> };
}
