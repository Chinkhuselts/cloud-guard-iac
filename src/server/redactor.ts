import type { RedactionPreview } from '../shared/types.ts';

interface RedactionRule {
  label: string;
  regex: RegExp;
  replacement: string | ((...args: string[]) => string);
}

const REDACTION_RULES: RedactionRule[] = [
  {
    label: 'PEM Private Key',
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replacement: '[REDACTED_PRIVATE_KEY]',
  },
  {
    label: 'AWS Access Key ID',
    regex: /\b(AKIA|ASIA|AROA|AIDA)[A-Z0-9]{16}\b/g,
    replacement: '[REDACTED_AWS_ACCESS_KEY_ID]',
  },
  {
    label: 'Google API Key',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    replacement: '[REDACTED_GOOGLE_API_KEY]',
  },
  {
    label: 'GitHub Token',
    regex: /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g,
    replacement: '[REDACTED_GITHUB_TOKEN]',
  },
  {
    label: 'Slack Token',
    regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
    replacement: '[REDACTED_SLACK_TOKEN]',
  },
  {
    label: 'Bearer / JWT Token',
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    replacement: '[REDACTED_JWT_TOKEN]',
  },
  {
    label: 'Sensitive Assignment (Password / Secret / Token / Key)',
    regex:
      /\b(password|passwd|master_password|db_password|secret_key|aws_secret_access_key|access_token|auth_token|api_key|private_key|client_secret)\b(\s*[:=]\s*)"([^"\n]{3,})"/gi,
    replacement: (full: string, key: string, sep: string, value: string) =>
      /^\[REDACTED_[A-Z0-9_]+\]$/.test(value) ? full : `${key}${sep}"[REDACTED_CREDENTIAL]"`,
  },
];

export function redactSecrets(input: string): RedactionPreview {
  if (!input) {
    return {
      redactedSnippet: '',
      redactionCount: 0,
      redactedTypes: [],
    };
  }

  let output = input;
  let redactionCount = 0;
  const redactedTypesSet = new Set<string>();

  for (const rule of REDACTION_RULES) {
    output = output.replace(rule.regex, (...args: unknown[]) => {
      const fullMatch = String(args[0] ?? '');
      const result =
        typeof rule.replacement === 'function'
          ? rule.replacement(...(args.slice(0, 4) as string[]))
          : rule.replacement;
      if (result !== fullMatch) {
        redactionCount += 1;
        redactedTypesSet.add(rule.label);
      }
      return result;
    });
  }

  return {
    redactedSnippet: output,
    redactionCount,
    redactedTypes: Array.from(redactedTypesSet),
  };
}
