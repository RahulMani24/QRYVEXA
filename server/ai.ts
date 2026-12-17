import { GoogleGenAI } from '@google/genai';
import { getAppSettings } from './db.ts';

interface GroundedScanContext {
  projectName: string;
  isSampleFixture: boolean;
  scanId: string;
  osvQueryMode: string;
  riskScore: number;
  riskLevel: string;
  totalComponents: number;
  breakdown: Array<{ pillar: string; engine: string; score: number; maxScore: number }>;
  findings: Array<{
    id: string;
    engine: string;
    category: string;
    severity: string;
    title: string;
    cve_id: string;
    osv_id: string;
    package_name: string;
    package_version: string;
    fixed_version: string;
    file_path: string;
    remediation: string;
  }>;
}

export interface GeneratedReportPayload {
  aiProvider: 'gemini-4-hydrogen' | 'ollama' | 'deterministic';
  executiveSummary: string;
  evidenceGroundedAnalysis: string;
  recommendations: Array<{
    priority: string;
    action: string;
    linkedFindingIds: string[];
  }>;
}

function buildDeterministicReport(ctx: GroundedScanContext): GeneratedReportPayload {
  const crit = ctx.findings.filter((f) => f.severity === 'CRITICAL');
  const high = ctx.findings.filter((f) => f.severity === 'HIGH');
  const secrets = ctx.findings.filter((f) => f.category === 'secret_exposure');
  const vulns = ctx.findings.filter((f) => f.category === 'vulnerability');

  const executiveSummary =
    `DERIVERA assessment of ${ctx.projectName}${ctx.isSampleFixture ? ' (Sample Dataset Fixture)' : ''} ` +
    `evaluated ${ctx.totalComponents} software components and recorded ${ctx.findings.length} deduplicated findings ` +
    `(${crit.length} Critical, ${high.length} High). Composite risk score is ${ctx.riskScore}/100 (${ctx.riskLevel}), ` +
    `with OSV.dev query mode recorded as "${ctx.osvQueryMode}".`;

  const lines: string[] = [
    `1. Risk Score Decomposition: ${ctx.breakdown.map((b) => `${b.pillar} (${b.engine}): ${b.score}/${b.maxScore}`).join('; ')}.`,
  ];

  if (vulns.length > 0) {
    lines.push(
      `2. Known Vulnerabilities (${vulns.length}): Verified advisories include ${vulns
        .slice(0, 4)
        .map((v) => `${v.cve_id || v.osv_id} in ${v.package_name}@${v.package_version}`)
        .join(', ')}.`
    );
  }
  if (secrets.length > 0) {
    lines.push(
      `3. Secret Exposure (${secrets.length}): Redacted credential patterns were flagged in ${Array.from(
        new Set(secrets.map((s) => s.file_path))
      ).join(', ')}.`
    );
  }

  const recommendations = ctx.findings.slice(0, 6).map((f) => ({
    priority: f.severity,
    action: f.remediation || `Review and remediate ${f.title}`,
    linkedFindingIds: [f.id],
  }));

  return {
    aiProvider: 'deterministic',
    executiveSummary,
    evidenceGroundedAnalysis: lines.join('\n\n'),
    recommendations,
  };
}

function isAllowedOllamaUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
    return parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost';
  } catch {
    return false;
  }
}

export async function generateEvidenceGroundedReport(
  ctx: GroundedScanContext
): Promise<GeneratedReportPayload> {
  const settings = getAppSettings();
  const mode = settings.aiExplanationMode;

  const evidenceBlock = JSON.stringify(
    {
      projectName: ctx.projectName,
      isSampleFixture: ctx.isSampleFixture,
      scanId: ctx.scanId,
      osvQueryMode: ctx.osvQueryMode,
      riskScore: ctx.riskScore,
      riskLevel: ctx.riskLevel,
      totalComponents: ctx.totalComponents,
      breakdown: ctx.breakdown,
      findings: ctx.findings.slice(0, 25),
    },
    null,
    2
  );

  const systemInstruction =
    'You are QRYVEXA DERIVERA Security Analyst. Produce concise, evidence-grounded explanations and remediation steps strictly from the provided scanner JSON. Never invent CVEs, packages, scores, or claims not present in the evidence. Never claim to detect every zero-day vulnerability.';

  // 1. Try local Ollama if explicitly requested or auto when configured locally
  if ((mode === 'ollama' || (mode === 'auto' && !process.env.GEMINI_API_KEY)) && isAllowedOllamaUrl(settings.ollamaBaseUrl)) {
    try {
      const resp = await fetch(`${settings.ollamaBaseUrl.replace(/\/+$/, '')}/api/generate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          model: settings.ollamaModel,
          prompt: `${systemInstruction}\n\nReturn JSON with keys executiveSummary (string), evidenceGroundedAnalysis (string), and recommendations (array of {priority, action, linkedFindingIds}).\n\nEvidence:\n${evidenceBlock}`,
          format: 'json',
          stream: false,
        }),
        signal: AbortSignal.timeout(8000),
      });
      if (resp.ok) {
        const data = (await resp.json()) as { response?: string };
        if (data.response) {
          const parsed = JSON.parse(data.response) as Omit<GeneratedReportPayload, 'aiProvider'>;
          if (parsed.executiveSummary && parsed.evidenceGroundedAnalysis) {
            return {
              aiProvider: 'ollama',
              executiveSummary: parsed.executiveSummary,
              evidenceGroundedAnalysis: parsed.evidenceGroundedAnalysis,
              recommendations: Array.isArray(parsed.recommendations) ? parsed.recommendations : [],
            };
          }
        }
      }
    } catch {
      // Fallback cleanly to Gemini or deterministic engine
    }
  }

  // 2. Try Server-Side Gemini Interactions API if GEMINI_API_KEY is available
  if ((mode === 'gemini' || mode === 'auto') && process.env.GEMINI_API_KEY) {
    try {
      const ai = new GoogleGenAI({
        apiKey: process.env.GEMINI_API_KEY,
        httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
      });

      const interaction = await ai.interactions.create({
        model: 'gemini-4-hydrogen',
        system_instruction: systemInstruction,
        input: `Analyze this verified DERIVERA scan evidence and produce an executive summary, grounded technical analysis referencing exact finding IDs/CVEs, and prioritized remediation recommendations:\n\n${evidenceBlock}`,
        store: false,
        response_format: {
          type: 'text',
          mime_type: 'application/json',
          schema: {
            type: 'object',
            properties: {
              executiveSummary: { type: 'string' },
              evidenceGroundedAnalysis: { type: 'string' },
              recommendations: {
                type: 'array',
                items: {
                  type: 'object',
                  properties: {
                    priority: { type: 'string' },
                    action: { type: 'string' },
                    linkedFindingIds: { type: 'array', items: { type: 'string' } },
                  },
                  required: ['priority', 'action', 'linkedFindingIds'],
                },
              },
            },
            required: ['executiveSummary', 'evidenceGroundedAnalysis', 'recommendations'],
          },
        },
      });

      const raw = interaction.output_text?.trim();
      if (raw) {
        const parsed = JSON.parse(raw) as Omit<GeneratedReportPayload, 'aiProvider'>;
        return {
          aiProvider: 'gemini-4-hydrogen',
          executiveSummary: parsed.executiveSummary,
          evidenceGroundedAnalysis: parsed.evidenceGroundedAnalysis,
          recommendations: Array.isArray(parsed.recommendations) ? parsed.recommendations : [],
        };
      }
    } catch {
      // Fallback cleanly to deterministic evidence-grounded report
    }
  }

  return buildDeterministicReport(ctx);
}
