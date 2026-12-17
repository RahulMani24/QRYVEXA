import crypto from 'node:crypto';
import path from 'node:path';
import JSZip from 'jszip';

export interface IngestedFile {
  path: string;
  content: string;
  sha256: string;
  size: number;
}

export interface UploadGuardLimits {
  maxUploadBytes: number;
  maxArchiveFiles: number;
  maxDecompressedBytes: number;
  maxSingleFileBytes: number;
  maxCompressionRatio: number;
}

export interface IngestionResult {
  files: IngestedFile[];
  totalEntriesChecked: number;
  skippedBinaryOrOversized: number;
  warnings: string[];
}

const VIRTUAL_ROOT = path.posix.resolve('/sandbox');

const TEXT_EXTENSIONS = new Set([
  '.json',
  '.lock',
  '.yaml',
  '.yml',
  '.toml',
  '.txt',
  '.mod',
  '.sum',
  '.xml',
  '.gradle',
  '.kts',
  '.sh',
  '.bash',
  '.ps1',
  '.py',
  '.js',
  '.mjs',
  '.cjs',
  '.ts',
  '.tsx',
  '.jsx',
  '.env',
  '.example',
  '.cfg',
  '.ini',
  '.conf',
  '.md',
  '.sig',
  '.pem',
  '.pub',
  '.bundle',
  '.intoto',
]);

const TEXT_BASENAMES = new Set([
  'Dockerfile',
  'Containerfile',
  'Makefile',
  'Pipfile',
  'Pipfile.lock',
  'Gemfile',
  'Gemfile.lock',
  'Cargo.toml',
  'Cargo.lock',
  'go.mod',
  'go.sum',
  'pom.xml',
  'requirements.txt',
  'pyproject.toml',
  'package.json',
  'package-lock.json',
  'yarn.lock',
  'pnpm-lock.yaml',
  '.env',
  '.env.example',
  '.npmrc',
  '.pypirc',
]);

export function sanitizeAndConfinePath(rawEntryPath: string): string {
  if (!rawEntryPath || rawEntryPath.includes('\0')) {
    throw new Error(`Rejected unsafe path containing null bytes`);
  }

  const normalizedSlashes = rawEntryPath.replace(/\\/g, '/').replace(/^\/+/, '');
  if (/^[A-Za-z]:/.test(normalizedSlashes)) {
    throw new Error(`Rejected Windows drive-absolute archive path: ${rawEntryPath}`);
  }

  const segments = normalizedSlashes.split('/').filter(Boolean);
  if (segments.some((s) => s === '..')) {
    throw new Error(`Rejected path traversal attempt in archive entry: ${rawEntryPath}`);
  }

  const joined = segments.join('/');
  const resolved = path.posix.resolve(VIRTUAL_ROOT, joined);
  if (resolved !== VIRTUAL_ROOT && !resolved.startsWith(`${VIRTUAL_ROOT}/`)) {
    throw new Error(`Archive entry escaped sandbox root: ${rawEntryPath}`);
  }

  return joined;
}

function isInspectableTextFile(filePath: string): boolean {
  const base = path.posix.basename(filePath);
  if (TEXT_BASENAMES.has(base)) return true;
  if (base.startsWith('Dockerfile.')) return true;
  const ext = path.posix.extname(base).toLowerCase();
  return TEXT_EXTENSIONS.has(ext);
}

function looksBinary(buf: Buffer): boolean {
  const sampleLen = Math.min(buf.length, 1024);
  for (let i = 0; i < sampleLen; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

export async function safelyIngestZipBuffer(
  buffer: Buffer,
  limits: UploadGuardLimits
): Promise<IngestionResult> {
  if (buffer.length > limits.maxUploadBytes) {
    throw new Error(
      `Upload exceeds maximum allowed compressed size of ${(limits.maxUploadBytes / (1024 * 1024)).toFixed(1)} MB`
    );
  }

  const zip = await JSZip.loadAsync(buffer, { checkCRC32: true });
  const entries = Object.values(zip.files);

  if (entries.length > limits.maxArchiveFiles) {
    throw new Error(
      `Archive contains ${entries.length} entries, exceeding the maximum limit of ${limits.maxArchiveFiles} files (archive bomb protection)`
    );
  }

  let totalDecompressed = 0;
  let skippedBinaryOrOversized = 0;
  const files: IngestedFile[] = [];
  const warnings: string[] = [];

  for (const entry of entries) {
    const safePath = sanitizeAndConfinePath(entry.name);
    if (entry.dir || !safePath) continue;

    // Skip heavy vendor/build directories to protect memory
    if (
      safePath.includes('node_modules/') ||
      safePath.includes('.git/objects/') ||
      safePath.includes('__pycache__/') ||
      safePath.includes('venv/')
    ) {
      skippedBinaryOrOversized++;
      continue;
    }

    const rawBytes = await entry.async('nodebuffer');

    if (rawBytes.length > limits.maxSingleFileBytes) {
      skippedBinaryOrOversized++;
      warnings.push(`Skipped oversized file (${safePath}): exceeds single-file cap`);
      continue;
    }

    totalDecompressed += rawBytes.length;
    if (totalDecompressed > limits.maxDecompressedBytes) {
      throw new Error(
        `Archive decompressed payload exceeded ${(limits.maxDecompressedBytes / (1024 * 1024)).toFixed(1)} MB limit (archive bomb protection)`
      );
    }

    if (buffer.length > 0 && totalDecompressed / buffer.length > limits.maxCompressionRatio && totalDecompressed > 2 * 1024 * 1024) {
      throw new Error(
        `Archive compression ratio exceeded ${limits.maxCompressionRatio}:1 safety threshold (archive bomb protection)`
      );
    }

    const sha256 = crypto.createHash('sha256').update(rawBytes).digest('hex');

    if (!isInspectableTextFile(safePath) || looksBinary(rawBytes)) {
      // Still track binary artifacts by hash for D4 integrity baseline without loading text
      files.push({
        path: safePath,
        content: '',
        sha256,
        size: rawBytes.length,
      });
      skippedBinaryOrOversized++;
      continue;
    }

    files.push({
      path: safePath,
      content: rawBytes.toString('utf8'),
      sha256,
      size: rawBytes.length,
    });
  }

  return {
    files,
    totalEntriesChecked: entries.length,
    skippedBinaryOrOversized,
    warnings,
  };
}

export function safelyIngestSingleFile(
  filename: string,
  buffer: Buffer,
  limits: UploadGuardLimits
): IngestionResult {
  if (buffer.length > limits.maxSingleFileBytes) {
    throw new Error(`Uploaded file exceeds maximum size of ${(limits.maxSingleFileBytes / (1024 * 1024)).toFixed(1)} MB`);
  }
  const safePath = sanitizeAndConfinePath(path.posix.basename(filename));
  const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
  return {
    files: [
      {
        path: safePath,
        content: looksBinary(buffer) ? '' : buffer.toString('utf8'),
        sha256,
        size: buffer.length,
      },
    ],
    totalEntriesChecked: 1,
    skippedBinaryOrOversized: 0,
    warnings: [],
  };
}
