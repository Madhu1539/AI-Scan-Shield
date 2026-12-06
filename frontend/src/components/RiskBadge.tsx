import { AlertCircle, AlertTriangle, HelpCircle, Info, ShieldAlert } from 'lucide-react'
import type { RiskLevel } from '../types/api'

interface RiskBadgeProps {
  level: RiskLevel
  score?: number | null
  size?: 'sm' | 'lg'
}

/**
 * Risk status badge using icon + text + color (never color alone, spec §5.1).
 * Low uses neutral/info styling and the label "Low risk indicators" with NO green check/shield/safe wording (§5.3).
 */
export function RiskBadge({ level, score, size = 'sm' }: RiskBadgeProps) {
  const config: Record<
    RiskLevel,
    {
      label: string
      classes: string
      Icon: typeof Info
    }
  > = {
    low: {
      label: 'Low risk indicators',
      classes: 'bg-sky-950/70 text-sky-200 border-sky-700/60',
      Icon: Info,
    },
    medium: {
      label: 'Medium risk — Some warning signs',
      classes: 'bg-amber-950/70 text-amber-200 border-amber-600/60',
      Icon: AlertCircle,
    },
    high: {
      label: 'High risk — Multiple warning signs',
      classes: 'bg-orange-950/70 text-orange-200 border-orange-600/70',
      Icon: AlertTriangle,
    },
    critical: {
      label: 'Critical risk — Strong risk indicators',
      classes: 'bg-red-950/80 text-red-200 border-red-600/70',
      Icon: ShieldAlert,
    },
    unable_to_assess: {
      label: 'Unable to assess',
      classes: 'bg-slate-800 text-slate-200 border-slate-600',
      Icon: HelpCircle,
    },
  }

  const { label, classes, Icon } = config[level]
  const padding = size === 'lg' ? 'px-3.5 py-2 text-sm font-semibold' : 'px-2.5 py-1 text-xs font-medium'

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border ${classes} ${padding}`}
      role="status"
      aria-label={`Risk assessment: ${label}`}
    >
      <Icon className={size === 'lg' ? 'h-4 w-4 shrink-0' : 'h-3.5 w-3.5 shrink-0'} aria-hidden="true" />
      <span>{label}</span>
      {score !== null && score !== undefined && (
        <span className="ml-1 rounded bg-black/30 px-1.5 py-0.5 text-xs tabular-nums">
          {score}/100
        </span>
      )}
    </span>
  )
}
