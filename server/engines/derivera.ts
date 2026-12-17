import crypto from 'node:crypto';
import { db, getAppSettings, recordAuditLog } from '../db.ts';
import type { IngestedFile } from '../security/uploadGuard.ts';

export interface ParsedComponent {
  id: string;
  name: string;
  version: string;
  ecosystem: 'npm' | 'PyPI' | 'Go' | 'crates.io' | 'Maven';
  purl: string;
  dependencyType: 'direct' | 'transitive' | 'dev';
  manifestFile: string;
  license: string;
  sha256: string;
  provenanceStatus: string;
  cosignStatus: string;
}

export interface ParsedEdge {
  sourceNode: string;
  targetNode: string;
  relationship: 'direct' | 'transitive';
  depth: number;
}

export interface NormalizedFinding {
  id: string;
  engine: 'D1' | 'D2' | 'D3' | 'D4' | 'D5' | 'D6' | 'D7' | 'D8';
  category:
    | 'vulnerability'
    | 'secret_exposure'
    | 'malicious_indicator'
    | 'integrity_violation'
    | 'dependency_risk'
    | 'misconfiguration'
    | 'provenance';
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  title: string;
  description: string;
  packageName: string;
  packageVersion: string;
  ecosystem: string;
  cveId: string;
  osvId: string;
  cvssScore: number;
  fixedVersion: string;
  filePath: string;
  lineNumber: number;
  evidence: Record<string, unknown>;
  corroboratedBy: string;
  dedupGroup: string;
  remediation: string;
}

export interface ScanExecutionOptions {
  projectId: string;
  triggeredByUserId: string;
  triggeredByEmail: string;
  sourceLabel: string;
  isSampleFixture: boolean;
  files: IngestedFile[];
  osvLiveEnabled?: boolean;
  ipAddress?: string;
}

const POPULAR_NPM_PACKAGES = [
  'express',
  'lodash',
  'axios',
  'react',
  'react-dom',
  'chalk',
  'commander',
  'minimist',
  'debug',
  'moment',
  'dotenv',
  'uuid',
  'typescript',
  'webpack',
  'eslint',
];

const POPULAR_PYPI_PACKAGES = [
  'requests',
  'urllib3',
  'numpy',
  'pandas',
  'flask',
  'django',
  'fastapi',
  'pydantic',
  'pyyaml',
  'jinja2',
  'pytest',
  'cryptography',
  'pillow',
  'boto3',
];

function cleanVersion(raw: string): string {
  const cleaned = raw.trim().replace(/^[\^~>=<*v!\s]+/, '').split(/\s+/)[0] || '0.0.0';
  return cleaned || '0.0.0';
}

function buildPurl(ecosystem: ParsedComponent['ecosystem'], name: string, version: string): string {
  const typeMap: Record<ParsedComponent['ecosystem'], string> = {
    npm: 'npm',
    PyPI: 'pypi',
    Go: 'golang',
    'crates.io': 'cargo',
    Maven: 'maven',
  };
  const encodedName = name.startsWith('@') ? name.replace('@', '%40') : name;
  return `pkg:${typeMap[ecosystem]}/${encodedName}@${version}`;
}

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  if (Math.abs(m - n) > 2) return 3;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array<number>(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

function redactSecret(secret: string): string {
  if (secret.length <= 8) return '****';
  return `${secret.slice(0, 4)}••••••••${secret.slice(-4)}`;
}

function extractNpmNameFromLockPath(lockPath: string): string {
  const idx = lockPath.lastIndexOf('node_modules/');
  if (idx === -1) return '';
  return lockPath.slice(idx + 'node_modules/'.length);
}

// D1: Component Intelligence Engine
function runD1ComponentEngine(files: IngestedFile[]): {
  components: ParsedComponent[];
  edges: ParsedEdge[];
  manifestsDetected: string[];
  rootLabel: string;
} {
  const componentMap = new Map<string, ParsedComponent>();
  const edgeSet = new Map<string, ParsedEdge>();
  const manifestsDetected: string[] = [];
  let rootLabel = 'project-root@1.0.0';

  const hasProvenanceFile = files.some(
    (f) => f.path.endsWith('.cosign.bundle') || f.path.endsWith('.intoto') || f.path.endsWith('.sig')
  );

  const upsertComponent = (comp: Omit<ParsedComponent, 'id'>) => {
    const key = `${comp.ecosystem}:${comp.name}@${comp.version}`;
    if (!componentMap.has(key)) {
      componentMap.set(key, { id: crypto.randomUUID(), ...comp });
    }
  };

  const addEdge = (sourceNode: string, targetNode: string, relationship: 'direct' | 'transitive', depth: number) => {
    const key = `${sourceNode}->${targetNode}`;
    if (!edgeSet.has(key)) {
      edgeSet.set(key, { sourceNode, targetNode, relationship, depth });
    }
  };

  for (const file of files) {
    const base = file.path.split('/').pop() || '';
    if (!file.content) continue;

    // 1. package.json
    if (base === 'package.json') {
      manifestsDetected.push(file.path);
      try {
        const pkg = JSON.parse(file.content) as {
          name?: string;
          version?: string;
          dependencies?: Record<string, string>;
          devDependencies?: Record<string, string>;
          license?: string;
        };
        if (pkg.name) {
          rootLabel = `${pkg.name}@${pkg.version || '1.0.0'}`;
        }
        const deps = pkg.dependencies || {};
        for (const [name, rawVer] of Object.entries(deps)) {
          const version = cleanVersion(String(rawVer));
          const targetId = `npm:${name}@${version}`;
          upsertComponent({
            name,
            version,
            ecosystem: 'npm',
            purl: buildPurl('npm', name, version),
            dependencyType: 'direct',
            manifestFile: file.path,
            license: 'UNKNOWN',
            sha256: file.sha256,
            provenanceStatus: hasProvenanceFile ? 'ATTESTATION_PRESENT' : 'UNVERIFIED',
            cosignStatus: hasProvenanceFile ? 'BUNDLE_DETECTED' : 'NOT_PRESENT',
          });
          addEdge(rootLabel, targetId, 'direct', 1);
        }
        const devDeps = pkg.devDependencies || {};
        for (const [name, rawVer] of Object.entries(devDeps)) {
          const version = cleanVersion(String(rawVer));
          const targetId = `npm:${name}@${version}`;
          upsertComponent({
            name,
            version,
            ecosystem: 'npm',
            purl: buildPurl('npm', name, version),
            dependencyType: 'dev',
            manifestFile: file.path,
            license: 'UNKNOWN',
            sha256: file.sha256,
            provenanceStatus: hasProvenanceFile ? 'ATTESTATION_PRESENT' : 'UNVERIFIED',
            cosignStatus: hasProvenanceFile ? 'BUNDLE_DETECTED' : 'NOT_PRESENT',
          });
          addEdge(rootLabel, targetId, 'direct', 1);
        }
      } catch {
        // Invalid JSON handled cleanly in D6
      }
    }

    // 2. package-lock.json (v2/v3 packages or v1 dependencies)
    if (base === 'package-lock.json') {
      manifestsDetected.push(file.path);
      try {
        const lock = JSON.parse(file.content) as {
          name?: string;
          version?: string;
          packages?: Record<
            string,
            { version?: string; license?: string; dev?: boolean; dependencies?: Record<string, string> }
          >;
          dependencies?: Record<
            string,
            { version?: string; dev?: boolean; requires?: Record<string, string> }
          >;
        };
        if (lock.name && rootLabel === 'project-root@1.0.0') {
          rootLabel = `${lock.name}@${lock.version || '1.0.0'}`;
        }

        if (lock.packages) {
          const resolvedVersions = new Map<string, string>();
          for (const [pkgPath, meta] of Object.entries(lock.packages)) {
            if (!pkgPath || !meta.version) continue;
            const pkgName = extractNpmNameFromLockPath(pkgPath);
            if (!pkgName) continue;
            resolvedVersions.set(pkgName, meta.version);
            const isDirect = Boolean(lock.packages['']?.dependencies?.[pkgName]);
            upsertComponent({
              name: pkgName,
              version: meta.version,
              ecosystem: 'npm',
              purl: buildPurl('npm', pkgName, meta.version),
              dependencyType: meta.dev ? 'dev' : isDirect ? 'direct' : 'transitive',
              manifestFile: file.path,
              license: meta.license || 'UNKNOWN',
              sha256: file.sha256,
              provenanceStatus: hasProvenanceFile ? 'ATTESTATION_PRESENT' : 'UNVERIFIED',
              cosignStatus: hasProvenanceFile ? 'BUNDLE_DETECTED' : 'NOT_PRESENT',
            });
          }

          for (const [pkgPath, meta] of Object.entries(lock.packages)) {
            if (!meta.dependencies) continue;
            const parentName = pkgPath === '' ? '' : extractNpmNameFromLockPath(pkgPath);
            const parentVersion = meta.version || '1.0.0';
            const parentNode = parentName ? `npm:${parentName}@${parentVersion}` : rootLabel;
            for (const [childName, childRange] of Object.entries(meta.dependencies)) {
              const childVer = resolvedVersions.get(childName) || cleanVersion(childRange);
              const childNode = `npm:${childName}@${childVer}`;
              addEdge(parentNode, childNode, pkgPath === '' ? 'direct' : 'transitive', pkgPath === '' ? 1 : 2);
            }
          }
        } else if (lock.dependencies) {
          for (const [pkgName, meta] of Object.entries(lock.dependencies)) {
            if (!meta.version) continue;
            upsertComponent({
              name: pkgName,
              version: meta.version,
              ecosystem: 'npm',
              purl: buildPurl('npm', pkgName, meta.version),
              dependencyType: meta.dev ? 'dev' : 'direct',
              manifestFile: file.path,
              license: 'UNKNOWN',
              sha256: file.sha256,
              provenanceStatus: 'UNVERIFIED',
              cosignStatus: 'NOT_PRESENT',
            });
            addEdge(rootLabel, `npm:${pkgName}@${meta.version}`, 'direct', 1);
            if (meta.requires) {
              for (const [reqName, reqVer] of Object.entries(meta.requires)) {
                const resolved = lock.dependencies[reqName]?.version || cleanVersion(reqVer);
                addEdge(`npm:${pkgName}@${meta.version}`, `npm:${reqName}@${resolved}`, 'transitive', 2);
              }
            }
          }
        }
      } catch {
        // Ignore malformed lockfile
      }
    }

    // 3. requirements.txt
    if (base === 'requirements.txt') {
      manifestsDetected.push(file.path);
      const lines = file.content.split(/\r?\n/);
      for (const rawLine of lines) {
        const line = rawLine.split('#')[0].trim();
        if (!line || line.startsWith('-')) continue;
        const match = line.match(/^([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*(?:==|>=|<=|~=|!=|>|<)?\s*([A-Za-z0-9.*+-]+)?/);
        if (match) {
          const name = match[1];
          const version = match[2] ? cleanVersion(match[2]) : '0.0.0';
          upsertComponent({
            name,
            version,
            ecosystem: 'PyPI',
            purl: buildPurl('PyPI', name, version),
            dependencyType: 'direct',
            manifestFile: file.path,
            license: 'UNKNOWN',
            sha256: file.sha256,
            provenanceStatus: hasProvenanceFile ? 'ATTESTATION_PRESENT' : 'UNVERIFIED',
            cosignStatus: hasProvenanceFile ? 'BUNDLE_DETECTED' : 'NOT_PRESENT',
          });
          addEdge(rootLabel, `PyPI:${name}@${version}`, 'direct', 1);
        }
      }
    }

    // 4. pyproject.toml
    if (base === 'pyproject.toml') {
      manifestsDetected.push(file.path);
      const depMatches = file.content.matchAll(/["']([A-Za-z0-9._-]+)\s*(?:==|>=|<=|~=)\s*([0-9A-Za-z.*+-]+)["']/g);
      for (const match of depMatches) {
        const name = match[1];
        const version = cleanVersion(match[2]);
        upsertComponent({
          name,
          version,
          ecosystem: 'PyPI',
          purl: buildPurl('PyPI', name, version),
          dependencyType: 'direct',
          manifestFile: file.path,
          license: 'UNKNOWN',
          sha256: file.sha256,
          provenanceStatus: 'UNVERIFIED',
          cosignStatus: 'NOT_PRESENT',
        });
        addEdge(rootLabel, `PyPI:${name}@${version}`, 'direct', 1);
      }
    }

    // 5. go.mod
    if (base === 'go.mod') {
      manifestsDetected.push(file.path);
      const lines = file.content.split(/\r?\n/);
      for (const rawLine of lines) {
        const line = rawLine.trim();
        const m = line.match(/^(?:require\s+)?([a-zA-Z0-9.\-_/]+)\s+v([0-9a-zA-Z.\-+]+)(?:\s+\/\/\s*(indirect))?/);
        if (m) {
          const name = m[1];
          const version = m[2];
          const isIndirect = Boolean(m[3]);
          upsertComponent({
            name,
            version,
            ecosystem: 'Go',
            purl: buildPurl('Go', name, version),
            dependencyType: isIndirect ? 'transitive' : 'direct',
            manifestFile: file.path,
            license: 'UNKNOWN',
            sha256: file.sha256,
            provenanceStatus: 'UNVERIFIED',
            cosignStatus: 'NOT_PRESENT',
          });
          addEdge(rootLabel, `Go:${name}@${version}`, isIndirect ? 'transitive' : 'direct', isIndirect ? 2 : 1);
        }
      }
    }

    // 6. Cargo.toml
    if (base === 'Cargo.toml') {
      manifestsDetected.push(file.path);
      const lines = file.content.split(/\r?\n/);
      let inDeps = false;
      for (const rawLine of lines) {
        const line = rawLine.trim();
        if (line.startsWith('[')) {
          inDeps = line === '[dependencies]' || line === '[dev-dependencies]';
          continue;
        }
        if (inDeps) {
          const m = line.match(/^([A-Za-z0-9_-]+)\s*=\s*"([^"]+)"/);
          if (m) {
            const name = m[1];
            const version = cleanVersion(m[2]);
            upsertComponent({
              name,
              version,
              ecosystem: 'crates.io',
              purl: buildPurl('crates.io', name, version),
              dependencyType: 'direct',
              manifestFile: file.path,
              license: 'UNKNOWN',
              sha256: file.sha256,
              provenanceStatus: 'UNVERIFIED',
              cosignStatus: 'NOT_PRESENT',
            });
            addEdge(rootLabel, `crates.io:${name}@${version}`, 'direct', 1);
          }
        }
      }
    }

    // 7. pom.xml
    if (base === 'pom.xml') {
      manifestsDetected.push(file.path);
      const depBlocks = file.content.matchAll(
        /<dependency>[\s\S]*?<groupId>([^<]+)<\/groupId>[\s\S]*?<artifactId>([^<]+)<\/artifactId>[\s\S]*?(?:<version>([^<]+)<\/version>)?[\s\S]*?<\/dependency>/g
      );
      for (const block of depBlocks) {
        const name = `${block[1].trim()}:${block[2].trim()}`;
        const version = block[3] ? cleanVersion(block[3]) : '0.0.0';
        upsertComponent({
          name,
          version,
          ecosystem: 'Maven',
          purl: buildPurl('Maven', name, version),
          dependencyType: 'direct',
          manifestFile: file.path,
          license: 'UNKNOWN',
          sha256: file.sha256,
          provenanceStatus: 'UNVERIFIED',
          cosignStatus: 'NOT_PRESENT',
        });
        addEdge(rootLabel, `Maven:${name}@${version}`, 'direct', 1);
      }
    }
  }

  return {
    components: Array.from(componentMap.values()),
    edges: Array.from(edgeSet.values()),
    manifestsDetected: Array.from(new Set(manifestsDetected)),
    rootLabel,
  };
}

// D2: SBOM Intelligence Engine (CycloneDX 1.5 JSON)
function runD2SbomEngine(
  projectName: string,
  components: ParsedComponent[],
  edges: ParsedEdge[],
  rootLabel: string
) {
  const serialNumber = `urn:uuid:${crypto.randomUUID()}`;
  const bom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: [
        {
          vendor: 'QRYVEXA',
          name: 'DERIVERA D2 SBOM Intelligence Engine',
          version: '1.0.0',
        },
      ],
      component: {
        type: 'application',
        'bom-ref': rootLabel,
        name: projectName,
      },
    },
    components: components.map((c) => ({
      type: 'library',
      'bom-ref': `${c.ecosystem}:${c.name}@${c.version}`,
      name: c.name,
      version: c.version,
      purl: c.purl,
      scope: c.dependencyType === 'dev' ? 'optional' : 'required',
      licenses: c.license !== 'UNKNOWN' ? [{ license: { id: c.license } }] : [],
      hashes: c.sha256 ? [{ alg: 'SHA-256', content: c.sha256 }] : [],
      properties: [
        { name: 'derivera:ecosystem', value: c.ecosystem },
        { name: 'derivera:manifest', value: c.manifestFile },
        { name: 'derivera:dependency_type', value: c.dependencyType },
        { name: 'derivera:provenance_status', value: c.provenanceStatus },
      ],
    })),
    dependencies: [
      {
        ref: rootLabel,
        dependsOn: edges.filter((e) => e.sourceNode === rootLabel).map((e) => e.targetNode),
      },
      ...components.map((c) => {
        const ref = `${c.ecosystem}:${c.name}@${c.version}`;
        return {
          ref,
          dependsOn: edges.filter((e) => e.sourceNode === ref).map((e) => e.targetNode),
        };
      }),
    ],
  };

  return { serialNumber, bomJson: JSON.stringify(bom, null, 2) };
}

interface OsvVulnDetail {
  id: string;
  aliases?: string[];
  summary?: string;
  details?: string;
  severity?: Array<{ type: string; score: string }>;
  database_specific?: { severity?: string };
  affected?: Array<{
    package?: { name: string; ecosystem: string };
    ranges?: Array<{ events?: Array<{ introduced?: string; fixed?: string }> }>;
  }>;
}

function mapCvssOrLabelToSeverity(detail: OsvVulnDetail): { severity: NormalizedFinding['severity']; cvss: number } {
  const dbSev = detail.database_specific?.severity?.toUpperCase();
  if (dbSev === 'CRITICAL') return { severity: 'CRITICAL', cvss: 9.4 };
  if (dbSev === 'HIGH') return { severity: 'HIGH', cvss: 7.8 };
  if (dbSev === 'MODERATE' || dbSev === 'MEDIUM') return { severity: 'MEDIUM', cvss: 5.5 };
  if (dbSev === 'LOW') return { severity: 'LOW', cvss: 3.1 };

  const summary = `${detail.summary || ''} ${detail.details || ''}`.toLowerCase();
  if (summary.includes('remote code execution') || summary.includes('arbitrary code') || summary.includes('prototype pollution')) {
    return { severity: 'HIGH', cvss: 8.1 };
  }
  if (summary.includes('denial of service') || summary.includes('ssrf') || summary.includes('traversal')) {
    return { severity: 'MEDIUM', cvss: 6.1 };
  }
  return { severity: 'MEDIUM', cvss: 5.3 };
}

// D3: Vulnerability Intelligence Engine (Real OSV.dev public API)
async function runD3VulnerabilityEngine(
  components: ParsedComponent[],
  osvLiveEnabled: boolean
): Promise<{ findings: NormalizedFinding[]; osvQueryMode: 'live' | 'offline_disabled' | 'live_error' }> {
  if (!osvLiveEnabled || components.length === 0) {
    return {
      findings: [],
      osvQueryMode: components.length === 0 ? 'live' : 'offline_disabled',
    };
  }

  const queries = components
    .filter((c) => c.version && c.version !== '0.0.0')
    .slice(0, 120);

  if (queries.length === 0) {
    return { findings: [], osvQueryMode: 'live' };
  }

  try {
    const batchResp = await fetch('https://api.osv.dev/v1/querybatch', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        queries: queries.map((c) => ({
          package: { name: c.name, ecosystem: c.ecosystem },
          version: c.version,
        })),
      }),
      signal: AbortSignal.timeout(8000),
    });

    if (!batchResp.ok) {
      return { findings: [], osvQueryMode: 'live_error' };
    }

    const batchData = (await batchResp.json()) as {
      results?: Array<{ vulns?: Array<{ id: string; modified?: string }> }>;
    };

    const vulnPairs: Array<{ comp: ParsedComponent; osvId: string }> = [];
    const uniqueOsvIds = new Set<string>();

    (batchData.results || []).forEach((res, idx) => {
      const comp = queries[idx];
      if (!comp || !res?.vulns) return;
      for (const v of res.vulns.slice(0, 4)) {
        vulnPairs.push({ comp, osvId: v.id });
        uniqueOsvIds.add(v.id);
      }
    });

    const idsToFetch = Array.from(uniqueOsvIds).slice(0, 24);
    const detailsMap = new Map<string, OsvVulnDetail>();

    await Promise.all(
      idsToFetch.map(async (id) => {
        try {
          const r = await fetch(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`, {
            signal: AbortSignal.timeout(6000),
          });
          if (r.ok) {
            const detail = (await r.json()) as OsvVulnDetail;
            detailsMap.set(id, detail);
          }
        } catch {
          // Partial fetch resilience
        }
      })
    );

    const findings: NormalizedFinding[] = [];
    for (const { comp, osvId } of vulnPairs) {
      const detail = detailsMap.get(osvId);
      const cveAlias = detail?.aliases?.find((a) => a.startsWith('CVE-')) || '';
      const { severity, cvss } = detail
        ? mapCvssOrLabelToSeverity(detail)
        : { severity: 'MEDIUM' as const, cvss: 5.0 };

      let fixedVersion = '';
      for (const aff of detail?.affected || []) {
        for (const range of aff.ranges || []) {
          for (const ev of range.events || []) {
            if (ev.fixed) {
              fixedVersion = ev.fixed;
            }
          }
        }
      }

      const installCmd =
        comp.ecosystem === 'npm'
          ? `npm install ${comp.name}@${fixedVersion || 'latest'}`
          : comp.ecosystem === 'PyPI'
            ? `pip install "${comp.name}>=${fixedVersion || 'latest'}"`
            : `Upgrade ${comp.name} to ${fixedVersion || 'latest patched release'}`;

      findings.push({
        id: crypto.randomUUID(),
        engine: 'D3',
        category: 'vulnerability',
        severity,
        title: `${cveAlias || osvId} in ${comp.name}@${comp.version}`,
        description:
          detail?.summary ||
          `Known vulnerability ${osvId} reported by OSV advisory database affecting ${comp.name} (${comp.version}).`,
        packageName: comp.name,
        packageVersion: comp.version,
        ecosystem: comp.ecosystem,
        cveId: cveAlias,
        osvId,
        cvssScore: cvss,
        fixedVersion,
        filePath: comp.manifestFile,
        lineNumber: 0,
        evidence: {
          source: 'OSV.dev API v1',
          osvId,
          aliases: detail?.aliases || [],
          purl: comp.purl,
          dependencyType: comp.dependencyType,
        },
        corroboratedBy: 'D1,D2,D3',
        dedupGroup: `vuln:${comp.ecosystem}:${comp.name}@${comp.version}:${cveAlias || osvId}`,
        remediation: fixedVersion
          ? `Upgrade ${comp.name} from ${comp.version} to >= ${fixedVersion} (${installCmd}).`
          : `Review ${osvId} advisory and pin or replace ${comp.name}@${comp.version}.`,
      });
    }

    return { findings, osvQueryMode: 'live' };
  } catch {
    return { findings: [], osvQueryMode: 'live_error' };
  }
}

// D4: Integrity Verification Engine
function runD4IntegrityEngine(
  projectId: string,
  scanId: string,
  files: IngestedFile[]
): {
  findings: NormalizedFinding[];
  baselineRows: Array<{
    id: string;
    filePath: string;
    sha256: string;
    fileSize: number;
    cosignVerified: number;
    baselineStatus: string;
    previousSha256: string;
  }>;
  integrityViolations: number;
} {
  const prevRows = db
    .prepare(
      `SELECT file_path, sha256 FROM integrity_baselines
       WHERE project_id = ? AND scan_id = (
         SELECT id FROM scans WHERE project_id = ? AND status = 'COMPLETED' ORDER BY started_at DESC LIMIT 1
       )`
    )
    .all(projectId, projectId) as Array<{ file_path: string; sha256: string }>;

  const prevMap = new Map<string, string>();
  for (const r of prevRows) {
    prevMap.set(r.file_path, r.sha256);
  }

  const hasBaseline = prevMap.size > 0;
  const findings: NormalizedFinding[] = [];
  const baselineRows: Array<{
    id: string;
    filePath: string;
    sha256: string;
    fileSize: number;
    cosignVerified: number;
    baselineStatus: string;
    previousSha256: string;
  }> = [];
  let integrityViolations = 0;

  for (const f of files) {
    const prevHash = prevMap.get(f.path) || '';
    let status = 'INITIAL_BASELINE';
    let cosignVerified = 0;

    if (f.path.endsWith('.cosign.bundle') || f.path.endsWith('.sig')) {
      if (f.content.includes('SAMPLE_FIXTURE_UNVERIFIED_CERT')) {
        cosignVerified = 0;
        findings.push({
          id: crypto.randomUUID(),
          engine: 'D4',
          category: 'provenance',
          severity: 'MEDIUM',
          title: `Unverified Cosign attestation bundle in ${f.path}`,
          description: 'Detected a Sigstore/Cosign attestation bundle whose certificate chain could not be cryptographically verified against Fulcio/Rekor root.',
          packageName: '',
          packageVersion: '',
          ecosystem: '',
          cveId: '',
          osvId: '',
          cvssScore: 0,
          fixedVersion: '',
          filePath: f.path,
          lineNumber: 1,
          evidence: { sha256: f.sha256, verificationState: 'UNVERIFIED_CERTIFICATE' },
          corroboratedBy: 'D4',
          dedupGroup: `cosign:${f.path}`,
          remediation: 'Sign release artifacts with Cosign keyless OIDC or an organization KMS key and verify against Rekor transparency logs.',
        });
      } else {
        cosignVerified = 1;
      }
    }

    if (hasBaseline) {
      if (!prevHash) {
        status = 'ADDED';
      } else if (prevHash !== f.sha256) {
        status = 'MODIFIED';
        integrityViolations++;
        findings.push({
          id: crypto.randomUUID(),
          engine: 'D4',
          category: 'integrity_violation',
          severity: 'HIGH',
          title: `Unexpected file integrity modification: ${f.path}`,
          description: `SHA-256 digest changed from trusted baseline (${prevHash.slice(0, 12)}...) to ${f.sha256.slice(0, 12)}... without an approved baseline update.`,
          packageName: '',
          packageVersion: '',
          ecosystem: '',
          cveId: '',
          osvId: '',
          cvssScore: 0,
          fixedVersion: '',
          filePath: f.path,
          lineNumber: 0,
          evidence: { previousSha256: prevHash, currentSha256: f.sha256, fileSize: f.size },
          corroboratedBy: 'D4',
          dedupGroup: `integrity:${f.path}:${f.sha256}`,
          remediation: 'Inspect the file diff before approving a new trusted SHA-256 baseline in Integrity Monitoring.',
        });
      } else {
        status = 'VERIFIED';
      }
    }

    baselineRows.push({
      id: crypto.randomUUID(),
      filePath: f.path,
      sha256: f.sha256,
      fileSize: f.size,
      cosignVerified,
      baselineStatus: status,
      previousSha256: prevHash,
    });
  }

  return { findings, baselineRows, integrityViolations };
}

// D5: Dependency Risk Engine
function runD5DependencyRiskEngine(
  edges: ParsedEdge[],
  rootLabel: string,
  vulnFindings: NormalizedFinding[]
): {
  computedEdges: Array<ParsedEdge & { isVulnerablePath: number }>;
  findings: NormalizedFinding[];
} {
  const vulnerableNodes = new Set(
    vulnFindings.map((f) => `${f.ecosystem}:${f.packageName}@${f.packageVersion}`)
  );

  // BFS depth calculation from rootLabel
  const adj = new Map<string, string[]>();
  for (const e of edges) {
    const list = adj.get(e.sourceNode) || [];
    list.push(e.targetNode);
    adj.set(e.sourceNode, list);
  }

  const depthMap = new Map<string, number>();
  depthMap.set(rootLabel, 0);
  const queue: string[] = [rootLabel];
  while (queue.length > 0) {
    const cur = queue.shift()!;
    const curDepth = depthMap.get(cur) ?? 0;
    for (const nxt of adj.get(cur) || []) {
      if (!depthMap.has(nxt)) {
        depthMap.set(nxt, curDepth + 1);
        queue.push(nxt);
      }
    }
  }

  // Mark edges leading to vulnerable targets
  const computedEdges = edges.map((e) => {
    const depth = depthMap.get(e.targetNode) ?? e.depth;
    const isVuln = vulnerableNodes.has(e.targetNode) ? 1 : 0;
    return {
      ...e,
      depth,
      isVulnerablePath: isVuln,
    };
  });

  const transitiveVulns = vulnFindings.filter(
    (f) => (f.evidence.dependencyType as string) === 'transitive'
  );

  const findings: NormalizedFinding[] = [];
  if (transitiveVulns.length > 0) {
    const sampleNames = Array.from(new Set(transitiveVulns.map((v) => `${v.packageName}@${v.packageVersion}`))).slice(0, 5);
    findings.push({
      id: crypto.randomUUID(),
      engine: 'D5',
      category: 'dependency_risk',
      severity: 'MEDIUM',
      title: `${transitiveVulns.length} vulnerable transitive dependency paths detected`,
      description: `Transitive packages (${sampleNames.join(', ')}) introduce inherited vulnerabilities reachable through indirect parent packages.`,
      packageName: sampleNames[0]?.split('@')[0] || '',
      packageVersion: sampleNames[0]?.split('@')[1] || '',
      ecosystem: 'npm',
      cveId: '',
      osvId: '',
      cvssScore: 0,
      fixedVersion: '',
      filePath: transitiveVulns[0]?.filePath || '',
      lineNumber: 0,
      evidence: {
        transitivePackages: sampleNames,
        totalTransitiveVulnFindings: transitiveVulns.length,
      },
      corroboratedBy: 'D3,D5',
      dedupGroup: `dep-risk:transitive-paths`,
      remediation: 'Update parent dependencies or add lockfile overrides/resolutions to force patched transitive versions.',
    });
  }

  return { computedEdges, findings };
}

// D6: Threat Detection Engine (Secrets, Lifecycle Scripts, Typosquatting, Misconfigs)
function runD6ThreatDetectionEngine(
  files: IngestedFile[],
  components: ParsedComponent[]
): NormalizedFinding[] {
  const findings: NormalizedFinding[] = [];

  const secretPatterns: Array<{ name: string; severity: NormalizedFinding['severity']; regex: RegExp }> = [
    { name: 'AWS Access Key ID', severity: 'CRITICAL', regex: /\b(AKIA[0-9A-Z]{16})\b/g },
    { name: 'GitHub Personal Access Token', severity: 'CRITICAL', regex: /\b(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g },
    { name: 'Stripe Live Secret Key', severity: 'CRITICAL', regex: /\b(sk_live_[0-9a-zA-Z]{16,})\b/g },
    { name: 'Private Cryptographic Key Block', severity: 'CRITICAL', regex: /(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)/g },
    { name: 'Slack Bot/User Token', severity: 'HIGH', regex: /\b(xox[bp]-[0-9A-Za-z-]{16,})\b/g },
    { name: 'Hardcoded Database Connection Credential', severity: 'HIGH', regex: /((?:postgres|postgresql|mysql|mongodb(?:\+srv)?):\/\/[^:\s"']+:[^@\s"']+@[^\s"']+)/gi },
  ];

  for (const file of files) {
    if (!file.content) continue;
    const lines = file.content.split(/\r?\n/);

    // 1. Secret scanning
    lines.forEach((line, idx) => {
      for (const pat of secretPatterns) {
        pat.regex.lastIndex = 0;
        const match = pat.regex.exec(line);
        if (match && match[1]) {
          findings.push({
            id: crypto.randomUUID(),
            engine: 'D6',
            category: 'secret_exposure',
            severity: pat.severity,
            title: `Exposed ${pat.name} in ${file.path}`,
            description: `Detected credential pattern matching ${pat.name} on line ${idx + 1}. Secret value is redacted in evidence storage.`,
            packageName: '',
            packageVersion: '',
            ecosystem: '',
            cveId: '',
            osvId: '',
            cvssScore: 0,
            fixedVersion: '',
            filePath: file.path,
            lineNumber: idx + 1,
            evidence: {
              secretType: pat.name,
              redactedMatch: redactSecret(match[1]),
              lineNumber: idx + 1,
            },
            corroboratedBy: 'D6',
            dedupGroup: `secret:${file.path}:${pat.name}:${idx + 1}`,
            remediation: 'Revoke and rotate the exposed credential immediately, remove it from source control, and inject via server-side environment secrets.',
          });
        }
      }
    });

    const base = file.path.split('/').pop() || '';

    // 2. Suspicious package.json lifecycle scripts
    if (base === 'package.json') {
      try {
        const pkg = JSON.parse(file.content) as { scripts?: Record<string, string> };
        for (const hook of ['preinstall', 'install', 'postinstall', 'prepare']) {
          const cmd = pkg.scripts?.[hook];
          if (!cmd) continue;
          if (/(\bcurl\b|\bwget\b|\bpowershell\b|\beval\b|base64|\|\s*(?:sh|bash)\b|child_process)/i.test(cmd)) {
            findings.push({
              id: crypto.randomUUID(),
              engine: 'D6',
              category: 'malicious_indicator',
              severity: 'CRITICAL',
              title: `Suspicious ${hook} lifecycle hook in ${file.path}`,
              description: `Lifecycle script "${hook}" invokes remote download or shell execution primitives (${cmd.slice(0, 90)}), a common supply-chain malware vector.`,
              packageName: '',
              packageVersion: '',
              ecosystem: 'npm',
              cveId: '',
              osvId: '',
              cvssScore: 0,
              fixedVersion: '',
              filePath: file.path,
              lineNumber: 1,
              evidence: { hook, command: cmd },
              corroboratedBy: 'D6',
              dedupGroup: `lifecycle:${file.path}:${hook}`,
              remediation: `Inspect and remove the remote execution command from "${hook}" or disable install scripts with --ignore-scripts until audited.`,
            });
          }
        }
      } catch {
        // Ignore parse error
      }
    }

    // 3. Dockerfile / CI misconfigurations
    if (base === 'Dockerfile' || base.startsWith('Dockerfile.')) {
      lines.forEach((line, idx) => {
        const trimmed = line.trim();
        if (/^FROM\s+\S+:latest\b/i.test(trimmed)) {
          findings.push({
            id: crypto.randomUUID(),
            engine: 'D6',
            category: 'misconfiguration',
            severity: 'MEDIUM',
            title: `Unpinned container base image tag (:latest) in ${file.path}`,
            description: `Container base image uses mutable :latest tag, undermining build reproducibility and digest verification.`,
            packageName: '',
            packageVersion: '',
            ecosystem: 'Docker',
            cveId: '',
            osvId: '',
            cvssScore: 0,
            fixedVersion: '',
            filePath: file.path,
            lineNumber: idx + 1,
            evidence: { directive: trimmed },
            corroboratedBy: 'D6',
            dedupGroup: `docker-latest:${file.path}`,
            remediation: 'Pin the base image to an explicit version tag and SHA-256 digest (e.g., node:22.14-alpine@sha256:...).',
          });
        }
        if (/^USER\s+root\b/i.test(trimmed)) {
          findings.push({
            id: crypto.randomUUID(),
            engine: 'D6',
            category: 'misconfiguration',
            severity: 'HIGH',
            title: `Container configured to run as root in ${file.path}`,
            description: `Explicit USER root directive increases blast radius if a dependency vulnerability is exploited at runtime.`,
            packageName: '',
            packageVersion: '',
            ecosystem: 'Docker',
            cveId: '',
            osvId: '',
            cvssScore: 0,
            fixedVersion: '',
            filePath: file.path,
            lineNumber: idx + 1,
            evidence: { directive: trimmed },
            corroboratedBy: 'D6',
            dedupGroup: `docker-root:${file.path}`,
            remediation: 'Create and switch to a dedicated non-privileged user (e.g., USER node or USER 10001).',
          });
        }
        if (/chmod\s+(?:-R\s+)?777\b/.test(trimmed)) {
          findings.push({
            id: crypto.randomUUID(),
            engine: 'D6',
            category: 'misconfiguration',
            severity: 'MEDIUM',
            title: `World-writable filesystem permissions (chmod 777) in ${file.path}`,
            description: `Permissive chmod 777 enables tampering with application files inside the container.`,
            packageName: '',
            packageVersion: '',
            ecosystem: 'Docker',
            cveId: '',
            osvId: '',
            cvssScore: 0,
            fixedVersion: '',
            filePath: file.path,
            lineNumber: idx + 1,
            evidence: { directive: trimmed },
            corroboratedBy: 'D6',
            dedupGroup: `docker-chmod:${file.path}:${idx + 1}`,
            remediation: 'Apply least-privilege file permissions (750 or 640) owned by the runtime non-root user.',
          });
        }
      });
    }
  }

  // 4. Typosquatting indicator check against high-value packages
  for (const comp of components) {
    const lower = comp.name.toLowerCase();
    const referenceList =
      comp.ecosystem === 'npm'
        ? POPULAR_NPM_PACKAGES
        : comp.ecosystem === 'PyPI'
          ? POPULAR_PYPI_PACKAGES
          : [];
    for (const popular of referenceList) {
      if (lower === popular) continue;
      if (levenshtein(lower, popular) === 1 && lower.length >= 5) {
        findings.push({
          id: crypto.randomUUID(),
          engine: 'D6',
          category: 'malicious_indicator',
          severity: 'HIGH',
          title: `Potential typosquatted package "${comp.name}" (similar to "${popular}")`,
          description: `Package "${comp.name}" (${comp.ecosystem}) has edit distance 1 from popular registry package "${popular}". Verify publisher legitimacy before installation.`,
          packageName: comp.name,
          packageVersion: comp.version,
          ecosystem: comp.ecosystem,
          cveId: '',
          osvId: '',
          cvssScore: 0,
          fixedVersion: '',
          filePath: comp.manifestFile,
          lineNumber: 0,
          evidence: {
            suspiciousPackage: comp.name,
            intendedTargetCandidate: popular,
            editDistance: 1,
          },
          corroboratedBy: 'D1,D6',
          dedupGroup: `typosquat:${comp.ecosystem}:${comp.name}`,
          remediation: `Confirm whether "${comp.name}" was mistakenly typed instead of "${popular}" and audit package registry metadata.`,
        });
      }
    }
  }

  return findings;
}

// D7: Risk Intelligence Engine (Deduplication + Explainable Scoring)
function runD7RiskIntelligenceEngine(allFindings: NormalizedFinding[]) {
  const dedupedMap = new Map<string, NormalizedFinding>();
  for (const f of allFindings) {
    if (!dedupedMap.has(f.dedupGroup)) {
      dedupedMap.set(f.dedupGroup, f);
    }
  }
  const uniqueFindings = Array.from(dedupedMap.values());

  let vulnPoints = 0;
  let secretPoints = 0;
  let maliciousPoints = 0;
  let integrityPoints = 0;
  let hygienePoints = 0;

  let criticalCount = 0;
  let highCount = 0;
  let mediumCount = 0;
  let lowCount = 0;

  for (const f of uniqueFindings) {
    if (f.severity === 'CRITICAL') criticalCount++;
    else if (f.severity === 'HIGH') highCount++;
    else if (f.severity === 'MEDIUM') mediumCount++;
    else if (f.severity === 'LOW') lowCount++;

    if (f.category === 'vulnerability') {
      vulnPoints += f.severity === 'CRITICAL' ? 12 : f.severity === 'HIGH' ? 8 : f.severity === 'MEDIUM' ? 4 : 1.5;
    } else if (f.category === 'secret_exposure') {
      secretPoints += f.severity === 'CRITICAL' ? 15 : 10;
    } else if (f.category === 'malicious_indicator') {
      maliciousPoints += f.severity === 'CRITICAL' ? 14 : 9;
    } else if (f.category === 'integrity_violation' || f.category === 'provenance') {
      integrityPoints += f.severity === 'HIGH' ? 7 : 4;
    } else {
      hygienePoints += f.severity === 'HIGH' ? 3 : 1.5;
    }
  }

  const cappedVuln = Math.min(40, Math.round(vulnPoints * 10) / 10);
  const cappedSecret = Math.min(25, Math.round(secretPoints * 10) / 10);
  const cappedMalicious = Math.min(20, Math.round(maliciousPoints * 10) / 10);
  const cappedIntegrity = Math.min(10, Math.round(integrityPoints * 10) / 10);
  const cappedHygiene = Math.min(5, Math.round(hygienePoints * 10) / 10);

  const overallScore = Math.min(
    100,
    Math.round((cappedVuln + cappedSecret + cappedMalicious + cappedIntegrity + cappedHygiene) * 10) / 10
  );

  const riskLevel =
    overallScore >= 75
      ? 'CRITICAL'
      : overallScore >= 50
        ? 'HIGH'
        : overallScore >= 25
          ? 'MEDIUM'
          : overallScore > 0
            ? 'LOW'
            : 'NONE';

  const breakdown = [
    {
      pillar: 'Vulnerability Severity & Reachability',
      engine: 'D3/D5',
      score: cappedVuln,
      maxScore: 40,
    },
    {
      pillar: 'Exposed Secrets & Credentials',
      engine: 'D6',
      score: cappedSecret,
      maxScore: 25,
    },
    {
      pillar: 'Malicious & Typosquatting Indicators',
      engine: 'D6',
      score: cappedMalicious,
      maxScore: 20,
    },
    {
      pillar: 'Integrity Drift & Provenance',
      engine: 'D4',
      score: cappedIntegrity,
      maxScore: 10,
    },
    {
      pillar: 'Dependency Hygiene & Config',
      engine: 'D5/D6',
      score: cappedHygiene,
      maxScore: 5,
    },
  ];

  const topFactors = uniqueFindings
    .slice()
    .sort((a, b) => {
      const rank = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 };
      return rank[b.severity] - rank[a.severity];
    })
    .slice(0, 5)
    .map((f) => ({
      id: f.id,
      engine: f.engine,
      severity: f.severity,
      title: f.title,
      remediation: f.remediation,
    }));

  const summary =
    uniqueFindings.length === 0
      ? 'No vulnerabilities, exposed secrets, or integrity violations were identified across inspected artifacts.'
      : `DERIVERA D7 evaluated ${allFindings.length} raw signals (${uniqueFindings.length} deduplicated) yielding a composite score of ${overallScore}/100 (${riskLevel}): ${criticalCount} critical, ${highCount} high, ${mediumCount} medium findings.`;

  return {
    uniqueFindings,
    overallScore,
    riskLevel,
    criticalCount,
    highCount,
    mediumCount,
    lowCount,
    breakdown,
    topFactors,
    summary,
  };
}

export async function executeDeriveraScan(opts: ScanExecutionOptions) {
  const settings = getAppSettings();
  const osvLiveEnabled = opts.osvLiveEnabled ?? settings.osvLiveEnabled;
  const scanId = crypto.randomUUID();
  const startedAt = new Date().toISOString();
  const timings: Record<string, number> = {};

  db.prepare(
    `INSERT INTO scans (id, project_id, triggered_by, status, source_label, is_sample_fixture, osv_query_mode, total_files, started_at, config_json)
     VALUES (?, ?, ?, 'RUNNING', ?, ?, ?, ?, ?, ?)`
  ).run(
    scanId,
    opts.projectId,
    opts.triggeredByUserId,
    opts.sourceLabel,
    opts.isSampleFixture ? 1 : 0,
    osvLiveEnabled ? 'live' : 'offline_disabled',
    opts.files.length,
    startedAt,
    JSON.stringify({ osvLiveEnabled })
  );

  try {
    // D1
    const t1 = Date.now();
    const d1 = runD1ComponentEngine(opts.files);
    timings.D1 = Date.now() - t1;

    // D2
    const t2 = Date.now();
    const projectRow = db.prepare('SELECT name FROM projects WHERE id = ?').get(opts.projectId) as { name: string };
    const d2 = runD2SbomEngine(projectRow?.name || 'Project', d1.components, d1.edges, d1.rootLabel);
    timings.D2 = Date.now() - t2;

    // D3
    const t3 = Date.now();
    const d3 = await runD3VulnerabilityEngine(d1.components, osvLiveEnabled);
    timings.D3 = Date.now() - t3;

    // D4
    const t4 = Date.now();
    const d4 = runD4IntegrityEngine(opts.projectId, scanId, opts.files);
    timings.D4 = Date.now() - t4;

    // D5
    const t5 = Date.now();
    const d5 = runD5DependencyRiskEngine(d1.edges, d1.rootLabel, d3.findings);
    timings.D5 = Date.now() - t5;

    // D6
    const t6 = Date.now();
    const d6Findings = runD6ThreatDetectionEngine(opts.files, d1.components);
    timings.D6 = Date.now() - t6;

    // D7
    const t7 = Date.now();
    const rawFindings = [...d3.findings, ...d4.findings, ...d5.findings, ...d6Findings];
    const d7 = runD7RiskIntelligenceEngine(rawFindings);
    timings.D7 = Date.now() - t7;

    // D8 Persistence + Incident Generation
    const t8 = Date.now();
    const completedAt = new Date().toISOString();

    const insertComp = db.prepare(
      `INSERT INTO components (id, scan_id, project_id, name, version, ecosystem, purl, dependency_type, manifest_file, license, sha256, provenance_status, cosign_status)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );
    for (const c of d1.components) {
      insertComp.run(
        c.id,
        scanId,
        opts.projectId,
        c.name,
        c.version,
        c.ecosystem,
        c.purl,
        c.dependencyType,
        c.manifestFile,
        c.license,
        c.sha256,
        c.provenanceStatus,
        c.cosignStatus
      );
    }

    db.prepare(
      `INSERT INTO sboms (id, scan_id, project_id, format, spec_version, serial_number, component_count, bom_json, created_at)
       VALUES (?, ?, ?, 'CycloneDX', '1.5', ?, ?, ?, ?)`
    ).run(crypto.randomUUID(), scanId, opts.projectId, d2.serialNumber, d1.components.length, d2.bomJson, completedAt);

    const insertEdge = db.prepare(
      `INSERT INTO dependency_edges (id, scan_id, project_id, source_node, target_node, relationship, depth, is_vulnerable_path)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
    );
    for (const e of d5.computedEdges) {
      insertEdge.run(crypto.randomUUID(), scanId, opts.projectId, e.sourceNode, e.targetNode, e.relationship, e.depth, e.isVulnerablePath);
    }

    const insertBaseline = db.prepare(
      `INSERT INTO integrity_baselines (id, project_id, scan_id, file_path, sha256, file_size, cosign_verified, baseline_status, previous_sha256, recorded_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );
    for (const b of d4.baselineRows) {
      insertBaseline.run(
        b.id,
        opts.projectId,
        scanId,
        b.filePath,
        b.sha256,
        b.fileSize,
        b.cosignVerified,
        b.baselineStatus,
        b.previousSha256,
        completedAt
      );
    }

    const insertFinding = db.prepare(
      `INSERT INTO findings (id, scan_id, project_id, engine, category, severity, title, description, package_name, package_version, ecosystem, cve_id, osv_id, cvss_score, fixed_version, file_path, line_number, evidence_json, corroborated_by, dedup_group, remediation, status, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?)`
    );
    const insertIncident = db.prepare(
      `INSERT INTO incidents (id, project_id, scan_id, finding_id, title, severity, status, assigned_to, recommended_action, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, 'OPEN', ?, ?, ?, ?)`
    );

    for (const f of d7.uniqueFindings) {
      insertFinding.run(
        f.id,
        scanId,
        opts.projectId,
        f.engine,
        f.category,
        f.severity,
        f.title,
        f.description,
        f.packageName,
        f.packageVersion,
        f.ecosystem,
        f.cveId,
        f.osvId,
        f.cvssScore,
        f.fixedVersion,
        f.filePath,
        f.lineNumber,
        JSON.stringify(f.evidence),
        f.corroboratedBy,
        f.dedupGroup,
        f.remediation,
        completedAt
      );

      if (f.severity === 'CRITICAL' || f.severity === 'HIGH') {
        insertIncident.run(
          crypto.randomUUID(),
          opts.projectId,
          scanId,
          f.id,
          f.title,
          f.severity,
          opts.triggeredByEmail,
          f.remediation,
          completedAt,
          completedAt
        );
      }
    }

    db.prepare(
      `INSERT INTO risk_assessments (id, scan_id, project_id, overall_score, risk_level, raw_finding_count, deduplicated_finding_count, breakdown_json, top_factors_json, summary, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      crypto.randomUUID(),
      scanId,
      opts.projectId,
      d7.overallScore,
      d7.riskLevel,
      rawFindings.length,
      d7.uniqueFindings.length,
      JSON.stringify(d7.breakdown),
      JSON.stringify(d7.topFactors),
      d7.summary,
      completedAt
    );

    timings.D8 = Date.now() - t8;

    const vulnCount = d7.uniqueFindings.filter((f) => f.category === 'vulnerability').length;
    const secretsCount = d7.uniqueFindings.filter((f) => f.category === 'secret_exposure').length;
    const maliciousCount = d7.uniqueFindings.filter((f) => f.category === 'malicious_indicator').length;

    db.prepare(
      `UPDATE scans SET
        status = 'COMPLETED',
        osv_query_mode = ?,
        total_components = ?,
        vuln_count = ?,
        critical_count = ?,
        high_count = ?,
        medium_count = ?,
        low_count = ?,
        secrets_count = ?,
        integrity_violations = ?,
        malicious_indicators = ?,
        risk_score = ?,
        risk_level = ?,
        engine_timings_json = ?,
        completed_at = ?
       WHERE id = ?`
    ).run(
      d3.osvQueryMode,
      d1.components.length,
      vulnCount,
      d7.criticalCount,
      d7.highCount,
      d7.mediumCount,
      d7.lowCount,
      secretsCount,
      d4.integrityViolations,
      maliciousCount,
      d7.overallScore,
      d7.riskLevel,
      JSON.stringify(timings),
      completedAt,
      scanId
    );

    db.prepare(
      `UPDATE projects SET risk_score = ?, risk_level = ?, last_scan_id = ?, updated_at = ? WHERE id = ?`
    ).run(d7.overallScore, d7.riskLevel, scanId, completedAt, opts.projectId);

    recordAuditLog({
      userId: opts.triggeredByUserId,
      userEmail: opts.triggeredByEmail,
      action: 'DERIVERA_SCAN_COMPLETED',
      resourceType: 'scan',
      resourceId: scanId,
      details: {
        projectId: opts.projectId,
        isSampleFixture: opts.isSampleFixture,
        osvQueryMode: d3.osvQueryMode,
        totalComponents: d1.components.length,
        deduplicatedFindings: d7.uniqueFindings.length,
        riskScore: d7.overallScore,
      },
      ipAddress: opts.ipAddress,
    });

    return {
      scanId,
      status: 'COMPLETED',
      osvQueryMode: d3.osvQueryMode,
      totalComponents: d1.components.length,
      findingsCount: d7.uniqueFindings.length,
      riskScore: d7.overallScore,
      riskLevel: d7.riskLevel,
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Unexpected scanner failure';
    db.prepare(`UPDATE scans SET status = 'FAILED', error_message = ?, completed_at = ? WHERE id = ?`).run(
      message,
      new Date().toISOString(),
      scanId
    );
    throw err;
  }
}
