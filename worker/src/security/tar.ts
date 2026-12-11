/**
 * Streaming, fail-closed `.tar.gz` security inspector (pure Web Standards — zero disk extraction).
 * Enforces identical safety bounds to Go internal/extensions/packages.go:
 * - Hard compressed (64 MiB) and uncompressed (128 MiB) streaming ceilings (defeats gzip bombs)
 * - Hard entry count ceiling (4096)
 * - Rejects leading `/`, `..` traversal, backslashes, NUL/control chars, symlinks, hardlinks, FIFOs, devices
 * - Computes exact per-file SHA-256 and extracts bounded text slices for secret scanning & README/CHANGELOG
 */

import { sha256Hex } from '../crypto/ed25519';

export const MAX_METADATA_BYTES = 1 * 1024 * 1024; // 1 MiB
export const MAX_TARBALL_BYTES = 64 * 1024 * 1024; // 64 MiB
export const MAX_UNCOMPRESSED_BYTES = 128 * 1024 * 1024; // 128 MiB
export const MAX_TAR_ENTRIES = 4096;
const MAX_TEXT_INSPECT_BYTES = 512 * 1024; // 512 KiB per text file for secret/README extraction

export interface InspectedTarFile {
  readonly path: string;
  readonly size: number;
  readonly sha256: string;
  readonly mode: number;
  readonly isBinaryHeader: boolean;
  readonly textSample: string | null;
}

export interface InspectedTarball {
  readonly files: ReadonlyMap<string, InspectedTarFile>;
  readonly totalEntries: number;
  readonly totalUncompressedBytes: number;
  readonly readmeMarkdown: string;
  readonly changelogMarkdown: string;
}

export class TarballSecurityError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = 'TarballSecurityError';
    this.code = code;
  }
}

export function validateSafeRelPath(raw: string): string {
  if (!raw || raw.length === 0) {
    throw new TarballSecurityError('unsafe_path', 'Empty path inside extension archive');
  }
  if (raw.includes('\0') || raw.includes('\\')) {
    throw new TarballSecurityError('unsafe_path', `Unsafe path "${raw}" contains NUL or backslash`);
  }
  if (raw.startsWith('/')) {
    throw new TarballSecurityError('unsafe_path', `Absolute path "${raw}" is not allowed in archive`);
  }
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      throw new TarballSecurityError('unsafe_path', `Control character in archive path "${raw}"`);
    }
  }
  // Normalize `./` prefix and verify no `..` traversal segments remain
  const rawParts = raw.split('/').filter((seg) => seg.length > 0 && seg !== '.');
  if (rawParts.length === 0) {
    throw new TarballSecurityError('unsafe_path', `Invalid archive path "${raw}"`);
  }
  for (const part of rawParts) {
    if (part === '..') {
      throw new TarballSecurityError('unsafe_path', `Path traversal "${raw}" is forbidden`);
    }
  }
  return rawParts.join('/');
}

function readAsciiZ(block: Uint8Array, start: number, len: number): string {
  let end = start;
  const max = start + len;
  while (end < max && block[end] !== 0) {
    end++;
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(block.subarray(start, end));
}

function parseOctal(block: Uint8Array, start: number, len: number): number {
  // Handle GNU base-256 binary size encoding if MSB is set
  if ((block[start]! & 0x80) !== 0) {
    let val = 0;
    for (let i = start + 1; i < start + len; i++) {
      val = val * 256 + block[i]!;
    }
    return val;
  }
  const str = readAsciiZ(block, start, len).trim();
  if (!str) return 0;
  const parsed = Number.parseInt(str, 8);
  if (!Number.isFinite(parsed) || parsed < 0) {
    throw new TarballSecurityError('malformed_tar', `Malformed octal field "${str}" in tar header`);
  }
  return parsed;
}

function isZeroBlock(block: Uint8Array): boolean {
  for (let i = 0; i < block.length; i++) {
    if (block[i] !== 0) return false;
  }
  return true;
}

function verifyHeaderChecksum(block: Uint8Array): boolean {
  const stored = parseOctal(block, 148, 8);
  let unsignedSum = 0;
  for (let i = 0; i < 512; i++) {
    unsignedSum += i >= 148 && i < 156 ? 32 : block[i]!;
  }
  return stored === unsignedSum;
}

function hasExecutableBinaryMagic(bytes: Uint8Array): boolean {
  if (bytes.length < 4) return false;
  // ELF
  if (bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46) return true;
  // Mach-O (32/64/universal big & little endian)
  const magic32 =
    ((bytes[0]! << 24) | (bytes[1]! << 16) | (bytes[2]! << 8) | bytes[3]!) >>> 0;
  if (
    magic32 === 0xfeedface ||
    magic32 === 0xcefaedfe ||
    magic32 === 0xfeedfacf ||
    magic32 === 0xcffaedfe ||
    magic32 === 0xcafebabe
  ) {
    return true;
  }
  // Windows PE ("MZ")
  if (bytes[0] === 0x4d && bytes[1] === 0x5a) return true;
  return false;
}

function looksTextual(path: string, bytes: Uint8Array): boolean {
  const lower = path.toLowerCase();
  if (
    /\.(m?js|c?js|m?ts|c?ts|tsx|jsx|py|rb|sh|bash|zsh|json|yaml|yml|toml|md|txt|env|cfg|conf|ini|go|rs|sql|html|css|xml)$/.test(
      lower,
    )
  ) {
    return true;
  }
  const sampleLen = Math.min(bytes.length, 512);
  for (let i = 0; i < sampleLen; i++) {
    if (bytes[i] === 0) return false;
  }
  return bytes.length > 0;
}

/**
 * Decompresses gzip bytes with an enforced streaming byte cap to prevent memory bombs.
 */
export async function gunzipBounded(
  compressed: Uint8Array,
  maxBytes = MAX_UNCOMPRESSED_BYTES,
): Promise<Uint8Array> {
  if (compressed.byteLength > MAX_TARBALL_BYTES) {
    throw new TarballSecurityError(
      'tarball_too_large',
      `Tarball exceeds compressed limit (${compressed.byteLength} > ${MAX_TARBALL_BYTES} bytes)`,
    );
  }
  const stream = new ReadableStream<Uint8Array<ArrayBuffer>>({
    start(controller) {
      const copy = new Uint8Array(new ArrayBuffer(compressed.byteLength));
      copy.set(compressed);
      controller.enqueue(copy);
      controller.close();
    },
  }).pipeThrough(new DecompressionStream('gzip') as unknown as TransformStream<Uint8Array<ArrayBuffer>, Uint8Array<ArrayBuffer>>);

  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new TarballSecurityError(
          'uncompressed_too_large',
          `Archive exceeds uncompressed limit (${maxBytes} bytes)`,
        );
      }
      chunks.push(value);
    }
  } catch (err) {
    if (err instanceof TarballSecurityError) throw err;
    throw new TarballSecurityError(
      'invalid_gzip',
      `Failed to decompress gzip archive: ${err instanceof Error ? err.message : String(err)}`,
    );
  }

  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

export async function inspectTarGz(
  compressed: Uint8Array,
  limits?: { maxUncompressedBytes?: number; maxEntries?: number },
): Promise<InspectedTarball> {
  const maxUncompressed = limits?.maxUncompressedBytes ?? MAX_UNCOMPRESSED_BYTES;
  const maxEntries = limits?.maxEntries ?? MAX_TAR_ENTRIES;
  const tar = await gunzipBounded(compressed, maxUncompressed);

  const files = new Map<string, InspectedTarFile>();
  let totalEntries = 0;
  let totalUncompressedBytes = 0;
  let readmeMarkdown = '';
  let changelogMarkdown = '';
  let paxNextPath: string | null = null;
  let gnuLongName: string | null = null;

  let offset = 0;
  while (offset + 512 <= tar.byteLength) {
    const header = tar.subarray(offset, offset + 512);
    offset += 512;

    if (isZeroBlock(header)) {
      break;
    }

    if (!verifyHeaderChecksum(header)) {
      throw new TarballSecurityError('malformed_tar', `Invalid tar header checksum at offset ${offset - 512}`);
    }

    const typeflag = String.fromCharCode(header[156]!);
    const size = parseOctal(header, 124, 12);
    const mode = parseOctal(header, 100, 8);
    const paddedSize = Math.ceil(size / 512) * 512;
    if (offset + size > tar.byteLength) {
      throw new TarballSecurityError('malformed_tar', 'Truncated tar entry payload');
    }
    const payload = tar.subarray(offset, offset + size);
    offset += paddedSize;

    // PAX extended header (`x`) or global (`g`)
    if (typeflag === 'x' || typeflag === 'g') {
      if (typeflag === 'x') {
        const paxText = new TextDecoder().decode(payload);
        for (const line of paxText.split('\n')) {
          const spaceIdx = line.indexOf(' ');
          if (spaceIdx > 0) {
            const kv = line.slice(spaceIdx + 1);
            if (kv.startsWith('path=')) {
              paxNextPath = kv.slice('path='.length);
            }
          }
        }
      }
      continue;
    }

    // GNU LongName (`L`)
    if (typeflag === 'L') {
      gnuLongName = new TextDecoder().decode(payload).replace(/\0+$/, '');
      continue;
    }

    const namePart = readAsciiZ(header, 0, 100);
    const prefixPart = readAsciiZ(header, 345, 155);
    const rawName = paxNextPath ?? gnuLongName ?? (prefixPart ? `${prefixPart}/${namePart}` : namePart);
    paxNextPath = null;
    gnuLongName = null;

    totalEntries++;
    if (totalEntries > maxEntries) {
      throw new TarballSecurityError(
        'too_many_entries',
        `Archive exceeds maximum entry count (${maxEntries})`,
      );
    }

    // Disallow symlinks, hardlinks, devices, FIFOs
    if (typeflag === '1' || typeflag === '2') {
      throw new TarballSecurityError(
        'forbidden_link',
        `Symlinks and hardlinks are forbidden in extension archives (${rawName})`,
      );
    }
    if (typeflag === '3' || typeflag === '4' || typeflag === '6') {
      throw new TarballSecurityError(
        'forbidden_special_file',
        `Device nodes and FIFOs are forbidden in extension archives (${rawName})`,
      );
    }

    // Directory (`5`) — validate path safety then skip
    if (typeflag === '5') {
      const cleanedDir = rawName.replace(/\/+$/, '');
      if (cleanedDir && cleanedDir !== '.') {
        validateSafeRelPath(cleanedDir);
      }
      continue;
    }

    // Only regular files (`0` or `\0`) permitted
    if (typeflag !== '0' && typeflag !== '\0') {
      throw new TarballSecurityError(
        'unsupported_entry_type',
        `Unsupported tar entry type "${typeflag}" for "${rawName}"`,
      );
    }

    const safePath = validateSafeRelPath(rawName);
    if (files.has(safePath)) {
      throw new TarballSecurityError('duplicate_path', `Duplicate file entry "${safePath}" in archive`);
    }

    totalUncompressedBytes += size;
    if (totalUncompressedBytes > maxUncompressed) {
      throw new TarballSecurityError(
        'uncompressed_too_large',
        `Uncompressed archive entries exceed ${maxUncompressed} bytes`,
      );
    }

    const digest = await sha256Hex(payload);
    const isBinary = hasExecutableBinaryMagic(payload);
    let textSample: string | null = null;
    if (!isBinary && looksTextual(safePath, payload)) {
      const slice = payload.byteLength > MAX_TEXT_INSPECT_BYTES ? payload.subarray(0, MAX_TEXT_INSPECT_BYTES) : payload;
      textSample = new TextDecoder('utf-8', { fatal: false }).decode(slice);
    }

    const lower = safePath.toLowerCase();
    if (!readmeMarkdown && (lower === 'readme.md' || lower === 'readme.txt')) {
      readmeMarkdown = textSample ?? '';
    }
    if (!changelogMarkdown && (lower === 'changelog.md' || lower === 'changes.md')) {
      changelogMarkdown = textSample ?? '';
    }

    files.set(safePath, {
      path: safePath,
      size,
      sha256: digest,
      mode,
      isBinaryHeader: isBinary,
      textSample,
    });
  }

  if (files.size === 0) {
    throw new TarballSecurityError('empty_archive', 'Extension archive contains no regular files');
  }

  return {
    files,
    totalEntries,
    totalUncompressedBytes,
    readmeMarkdown,
    changelogMarkdown,
  };
}
