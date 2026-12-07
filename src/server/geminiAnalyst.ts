import { GoogleGenAI, Type } from '@google/genai';
import { z } from 'zod';
import type { AiAnalysisResult, CisBenchmarkVersion, SeverityLevel } from '../shared/types.js';
import { redactSecrets } from './redactor.js';

export const GEMINI_ANALYST_MODEL = 'gemini-4-hydrogen';

export const AiAnalysisSchema = z.object({
  summary: z.string().min(10),
  securityImpact: z.string().min(10),
  attackScenario: z.string().min(10),
  remediationSteps: z.array(z.string().min(3)).min(1).max(8),
  saferTerraformCode: z.string().min(10),
  whySafer: z.string().min(10),
  tradeoffsAndConsiderations: z.array(z.string().min(3)).min(1).max(6),
});

export class AiServiceError extends Error {
  readonly statusCode: number;
  constructor(message: string, statusCode = 503) {
    super(message);
    this.name = 'AiServiceError';
    this.statusCode = statusCode;
  }
}

export function validateGeminiAnalysisJson(rawText: string): Omit<AiAnalysisResult, 'analyzedAt' | 'model'> {
  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(rawText);
  } catch {
    throw new AiServiceError('Gemini AI returned malformed JSON that failed validation.', 502);
  }

  const validated = AiAnalysisSchema.safeParse(parsedJson);
  if (!validated.success) {
    throw new AiServiceError(
      `Gemini AI response failed structured schema validation: ${validated.error.issues[0]?.message ?? 'invalid structure'}`,
      502
    );
  }

  return validated.data;
}

export async function analyzeFindingWithGemini(params: {
  consentConfirmed: boolean;
  checkId: string;
  checkName: string;
  resourceType: string;
  resourceId: string;
  filePath: string;
  severity: SeverityLevel;
  cisLabel: string;
  cisVersion: CisBenchmarkVersion;
  snippet: string;
}): Promise<AiAnalysisResult> {
  if (!params.consentConfirmed) {
    throw new AiServiceError(
      'Explicit user consent is required before sending redacted configuration evidence to Gemini AI.',
      400
    );
  }

  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    throw new AiServiceError(
      'Gemini AI Security Analyst is unavailable because GEMINI_API_KEY is not configured in Settings > Secrets.',
      503
    );
  }

  // Defense-in-depth: always redact secrets server-side before sending to Gemini
  const redaction = redactSecrets(params.snippet || '');

  const ai = new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });

  const prompt = [
    'Analyze the following deterministic AWS Terraform security finding.',
    'STRICT RULES:',
    '1. Base your explanation ONLY on the deterministic scanner finding and redacted Terraform snippet below.',
    '2. Do NOT invent new findings, do NOT alter the deterministic severity, and do NOT claim CIS compliance without verified evidence.',
    '3. Keep the attack scenario realistic and grounded—avoid hype or exaggeration.',
    '4. Provide a practical, safer AWS Terraform HCL snippet addressing this specific resource.',
    '',
    `Check ID: ${params.checkId}`,
    `Check Name: ${params.checkName}`,
    `Deterministic Severity: ${params.severity}`,
    `Resource Type: ${params.resourceType}`,
    `Resource Identifier: ${params.resourceId}`,
    `File Path: ${params.filePath}`,
    `CIS Benchmark Context (${params.cisVersion}): ${params.cisLabel}`,
    '',
    'Redacted Configuration Evidence:',
    redaction.redactedSnippet || '(No inline snippet provided; rely only on the Check ID and resource metadata above.)',
  ].join('\n');

  let responseText: string | undefined;
  try {
    const response = await ai.models.generateContent({
      model: GEMINI_ANALYST_MODEL,
      contents: prompt,
      config: {
        systemInstruction:
          'You are a senior AWS cloud security engineer. Return strictly valid JSON matching the schema. Explain vulnerabilities clearly, outline realistic risk, and provide actionable Terraform remediation with operational trade-offs.',
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            summary: {
              type: Type.STRING,
              description: 'Plain-language technical explanation of the misconfiguration.',
            },
            securityImpact: {
              type: Type.STRING,
              description: 'Potential security impact if left unresolved.',
            },
            attackScenario: {
              type: Type.STRING,
              description: 'Realistic, non-exaggerated attack scenario.',
            },
            remediationSteps: {
              type: Type.ARRAY,
              items: { type: Type.STRING },
              description: 'Ordered remediation steps for the engineer.',
            },
            saferTerraformCode: {
              type: Type.STRING,
              description: 'Example safer AWS Terraform HCL configuration.',
            },
            whySafer: {
              type: Type.STRING,
              description: 'Explanation of why the suggested Terraform code mitigates the risk.',
            },
            tradeoffsAndConsiderations: {
              type: Type.ARRAY,
              items: { type: Type.STRING },
              description: 'Operational trade-offs, compatibility notes, or blast-radius considerations.',
            },
          },
          required: [
            'summary',
            'securityImpact',
            'attackScenario',
            'remediationSteps',
            'saferTerraformCode',
            'whySafer',
            'tradeoffsAndConsiderations',
          ],
        },
      },
    });
    responseText = response.text;
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Upstream Gemini API error';
    throw new AiServiceError(`Gemini AI request failed: ${msg}`, 503);
  }

  if (!responseText) {
    throw new AiServiceError('Gemini AI returned an empty response.', 502);
  }

  const validated = validateGeminiAnalysisJson(responseText);
  return {
    ...validated,
    analyzedAt: new Date().toISOString(),
    model: GEMINI_ANALYST_MODEL,
  };
}
