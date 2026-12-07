import { Check, Copy } from 'lucide-react';
import { useState, type ReactNode } from 'react';

const KEYWORDS = new Set([
  'resource',
  'data',
  'provider',
  'terraform',
  'variable',
  'output',
  'locals',
  'module',
  'ingress',
  'egress',
  'rule',
  'statement',
  'true',
  'false',
  'null',
]);

function highlightHclLine(line: string): ReactNode[] {
  const trimmed = line.trimStart();
  if (trimmed.startsWith('#') || trimmed.startsWith('//')) {
    return [
      <span key="comment" className="text-slate-500 italic">
        {line}
      </span>,
    ];
  }

  // Tokenize strings, keywords, numbers safely via React nodes (no dangerouslySetInnerHTML)
  const tokenRegex = /("[^"]*"|\b(?:resource|data|provider|terraform|variable|output|locals|module|ingress|egress|rule|true|false|null)\b|\b\d+\b)/g;
  const parts: ReactNode[] = [];
  let lastIdx = 0;
  let match: RegExpExecArray | null;
  let tokenIdx = 0;

  while ((match = tokenRegex.exec(line)) !== null) {
    if (match.index > lastIdx) {
      parts.push(line.slice(lastIdx, match.index));
    }
    const token = match[0];
    if (token.startsWith('"')) {
      parts.push(
        <span key={`t-${tokenIdx++}`} className="text-[#047857]">
          {token}
        </span>
      );
    } else if (KEYWORDS.has(token)) {
      parts.push(
        <span key={`t-${tokenIdx++}`} className="text-[#1D4ED8] font-medium">
          {token}
        </span>
      );
    } else {
      parts.push(
        <span key={`t-${tokenIdx++}`} className="text-[#B45309]">
          {token}
        </span>
      );
    }
    lastIdx = tokenRegex.lastIndex;
  }

  if (lastIdx < line.length) {
    parts.push(line.slice(lastIdx));
  }

  return parts.length > 0 ? parts : [' '];
}

export function TerraformCodeBlock({
  code,
  title,
  dark = false,
}: {
  code: string;
  title?: string;
  dark?: boolean;
}) {
  const [copied, setCopied] = useState(false);
  const lines = code.split(/\r?\n/);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(code);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard blocked in non-HTTPS iframe contexts
    }
  };

  return (
    <div
      className={`rounded-lg border overflow-hidden ${
        dark ? 'bg-[#0F172A] border-slate-800 text-slate-100' : 'bg-[#F8FAFC] border-slate-200 text-slate-900'
      }`}
    >
      {title && (
        <div
          className={`flex items-center justify-between px-3.5 py-2 border-b text-xs ${
            dark ? 'border-slate-800 bg-[#0B1220] text-slate-300' : 'border-slate-200 bg-white text-slate-600'
          }`}
        >
          <span className="font-mono font-medium truncate">{title}</span>
          <button
            type="button"
            onClick={handleCopy}
            className={`inline-flex items-center gap-1.5 px-2 py-1 rounded text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
              dark
                ? 'hover:bg-slate-800 text-slate-300'
                : 'hover:bg-slate-100 text-slate-600'
            }`}
          >
            {copied ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
            <span>{copied ? 'Copied' : 'Copy'}</span>
          </button>
        </div>
      )}
      <div className="overflow-x-auto p-3.5 text-xs leading-5 font-mono">
        {lines.map((rawLine, index) => {
          // If the snippet already includes "12: ..." prefixes from Checkov evidence, preserve them cleanly
          const linePrefixMatch = rawLine.match(/^(\d+):\s?(.*)$/);
          const displayLineNumber = linePrefixMatch ? linePrefixMatch[1] : String(index + 1);
          const content = linePrefixMatch ? linePrefixMatch[2] : rawLine;

          return (
            <div key={index} className="flex gap-4 hover:bg-slate-500/5 px-1 rounded-sm">
              <span
                className={`select-none w-8 text-right shrink-0 tabular-nums ${
                  dark ? 'text-slate-500' : 'text-slate-400'
                }`}
              >
                {displayLineNumber}
              </span>
              <span className="whitespace-pre">{dark ? content : highlightHclLine(content)}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
