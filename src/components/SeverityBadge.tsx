import {
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Info,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import type { SeverityLevel, WorkflowStatus } from '../shared/types.js';

export function SeverityIndicator({ severity }: { severity: SeverityLevel }) {
  const styles: Record<
    SeverityLevel,
    { label: string; text: string; bg: string; border: string; Icon: typeof AlertOctagon }
  > = {
    CRITICAL: {
      label: 'Critical',
      text: 'text-[#B91C1C]',
      bg: 'bg-[#FEF2F2]',
      border: 'border-[#FECACA]',
      Icon: AlertOctagon,
    },
    HIGH: {
      label: 'High',
      text: 'text-[#C2410C]',
      bg: 'bg-[#FFF7ED]',
      border: 'border-[#FED7AA]',
      Icon: ShieldAlert,
    },
    MEDIUM: {
      label: 'Medium',
      text: 'text-[#B45309]',
      bg: 'bg-[#FFFBEB]',
      border: 'border-[#FDE68A]',
      Icon: AlertTriangle,
    },
    LOW: {
      label: 'Low',
      text: 'text-[#0369A1]',
      bg: 'bg-[#F0F9FF]',
      border: 'border-[#BAE6FD]',
      Icon: Info,
    },
    INFO: {
      label: 'Info',
      text: 'text-slate-600',
      bg: 'bg-slate-50',
      border: 'border-slate-200',
      Icon: Info,
    },
  };

  const cfg = styles[severity] ?? styles.MEDIUM;
  const Icon = cfg.Icon;

  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2 py-0.5 text-xs font-medium rounded border whitespace-nowrap shrink-0 ${cfg.bg} ${cfg.text} ${cfg.border}`}
    >
      <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
      <span>{cfg.label}</span>
    </span>
  );
}

export function WorkflowStatusIndicator({ status }: { status: WorkflowStatus }) {
  const styles: Record<
    WorkflowStatus,
    { text: string; bg: string; border: string; Icon: typeof Clock }
  > = {
    Open: {
      text: 'text-[#B91C1C]',
      bg: 'bg-[#FEF2F2]',
      border: 'border-[#FECACA]',
      Icon: AlertOctagon,
    },
    'In Progress': {
      text: 'text-[#1D4ED8]',
      bg: 'bg-[#EFF6FF]',
      border: 'border-[#BFDBFE]',
      Icon: Clock,
    },
    'Accepted Risk': {
      text: 'text-[#B45309]',
      bg: 'bg-[#FFFBEB]',
      border: 'border-[#FDE68A]',
      Icon: ShieldCheck,
    },
    Resolved: {
      text: 'text-[#15803D]',
      bg: 'bg-[#F0FDF4]',
      border: 'border-[#BBF7D0]',
      Icon: CheckCircle2,
    },
  };

  const cfg = styles[status];
  const Icon = cfg.Icon;

  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2 py-0.5 text-xs font-medium rounded border whitespace-nowrap shrink-0 ${cfg.bg} ${cfg.text} ${cfg.border}`}
    >
      <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
      <span>{status}</span>
    </span>
  );
}
