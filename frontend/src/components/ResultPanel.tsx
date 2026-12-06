import { useState } from 'react'
import { Link } from 'react-router-dom'
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  ExternalLink,
  HelpCircle,
  Info,
  RotateCcw,
  ShieldOff,
} from 'lucide-react'
import type { AnalysisResult, CheckResult } from '../types/api'
import { IncidentGuidance } from './IncidentGuidance'
import { RiskBadge } from './RiskBadge'

interface ResultPanelProps {
  result: AnalysisResult
  isAuthenticated?: boolean
  onAnalyzeAnother: () => void
  onRetry?: () => void
  onAddContext?: () => void
  onCheckLink?: (url: string) => void
  isCheckingLink?: boolean
}

function defangUrl(url: string): string {
  return url.replace(/^https:\/\//i, 'hxxps://').replace(/^http:\/\//i, 'hxxp://')
}

function checkStatusBadge(check: CheckResult) {
  switch (check.status) {
    case 'completed':
      return {
        label: 'Completed',
        className: 'bg-slate-800 text-sky-300 border-sky-700/50',
        Icon: CheckCircle2,
      }
    case 'unavailable':
      return {
        label: "Couldn't be checked right now",
        className: 'bg-amber-950/60 text-amber-200 border-amber-700/60',
        Icon: AlertTriangle,
      }
    case 'failed':
      return {
        label: 'This check could not be completed',
        className: 'bg-red-950/60 text-red-200 border-red-700/60',
        Icon: ShieldOff,
      }
    case 'not_applicable':
      return {
        label: 'Not applicable',
        className: 'bg-slate-900 text-slate-400 border-slate-700',
        Icon: HelpCircle,
      }
  }
}

export function ResultPanel({
  result,
  isAuthenticated = false,
  onAnalyzeAnother,
  onRetry,
  onAddContext,
  onCheckLink,
  isCheckingLink = false,
}: ResultPanelProps) {
  const [copied, setCopied] = useState(false)
  const [showScoring, setShowScoring] = useState(false)

  const handleCopy = async () => {
    const parts = [
      `AI Scam Shield Assessment (${result.request_id})`,
      `Risk Level: ${result.risk_level.toUpperCase()}${result.risk_score !== null ? ` (${result.risk_score}/100 — risk indicator, not a guarantee)` : ''}`,
      `Category: ${result.primary_category.replace(/_/g, ' ')}`,
      `Summary: ${result.summary}`,
    ]
    if (result.verdict_note) {
      parts.push(`Important Note: ${result.verdict_note}`)
    }
    if (result.indicators.length > 0) {
      parts.push(
        'Indicators:',
        ...result.indicators.map(
          (i) => `- [${i.severity}] ${i.type}: "${i.evidence_snippet}" — ${i.explanation}`,
        ),
      )
    }
    if (result.limitations.length > 0) {
      parts.push('Limitations:', ...result.limitations.map((l) => `- ${l}`))
    }
    try {
      await navigator.clipboard.writeText(parts.join('\n'))
      setCopied(true)
      setTimeout(() => setCopied(false), 2000)
    } catch {
      // Clipboard may be unavailable in test/restricted contexts
    }
  }

  return (
    <div className="space-y-5" data-testid="analysis-result">
      {/* §8.1 Partial Check Banner */}
      {result.status === 'partial' && (
        <div
          role="alert"
          className="flex items-start gap-3 rounded-xl border border-amber-600/60 bg-amber-950/40 p-4 text-sm text-amber-100"
        >
          <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-400" aria-hidden="true" />
          <div>
            <div className="font-semibold">Some checks could not run; this result is incomplete.</div>
            <p className="mt-0.5 text-xs text-amber-200/80">
              Unavailable or failed checks are never treated as &ldquo;nothing found&rdquo;. Verify independently.
            </p>
          </div>
        </div>
      )}

      {/* Verdict Card */}
      <section className="rounded-xl border border-slate-800 bg-[#0b1222] p-6">
        <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-3">
              <RiskBadge level={result.risk_level} score={result.risk_score} size="lg" />
              <span className="rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs font-medium text-slate-200">
                Category: {result.primary_category.replace(/_/g, ' ')}
              </span>
              <span className="text-xs text-slate-400">
                Language: {result.language.toUpperCase()}
              </span>
            </div>

            {/* §5.3 & §8: Required verdict_note directly beside the Low verdict, never hidden */}
            {result.risk_level === 'low' && result.verdict_note && (
              <div
                role="note"
                data-testid="low-verdict-note"
                className="flex items-start gap-2.5 rounded-lg border border-sky-700/50 bg-sky-950/40 p-3.5 text-sm text-sky-100"
              >
                <Info className="mt-0.5 h-4 w-4 shrink-0 text-sky-300" aria-hidden="true" />
                <span>{result.verdict_note}</span>
              </div>
            )}

            <p className="text-sm leading-relaxed text-slate-200">{result.summary}</p>
            <p className="text-xs text-slate-400">
              Score is a risk indicator, not a calibrated scam probability or safety guarantee. Request ID:{' '}
              <code className="text-slate-300">{result.request_id}</code>
            </p>
          </div>

          <div className="flex flex-wrap gap-2 shrink-0">
            {(result.status === 'partial' || result.risk_level === 'unable_to_assess') && onRetry && (
              <button
                type="button"
                onClick={onRetry}
                className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/50 bg-amber-950/50 px-3 py-2 text-xs font-medium text-amber-100 hover:bg-amber-900/50"
              >
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Retry</span>
              </button>
            )}
            {result.risk_level === 'unable_to_assess' && onAddContext && (
              <button
                type="button"
                onClick={onAddContext}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
              >
                <span>Add context</span>
              </button>
            )}
            <button
              type="button"
              onClick={handleCopy}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
            >
              <Copy className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{copied ? 'Copied' : 'Copy summary'}</span>
            </button>
            <button
              type="button"
              onClick={onAnalyzeAnother}
              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-3 py-2 text-xs font-medium text-white hover:bg-indigo-500"
            >
              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Analyze another</span>
            </button>
          </div>
        </div>

        {/* §7.5.1 How was this scored? */}
        <div className="mt-4 border-t border-slate-800 pt-3">
          <button
            type="button"
            onClick={() => setShowScoring((v) => !v)}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-indigo-300 hover:text-indigo-200"
            aria-expanded={showScoring}
          >
            {showScoring ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
            <span>How was this scored? ({result.score_breakdown.scoring_version})</span>
          </button>
          {showScoring && (
            <div className="mt-3 grid grid-cols-2 gap-3 rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs text-slate-300 sm:grid-cols-4">
              <div>
                <div className="text-slate-500">Rule / URL Score</div>
                <div className="font-mono text-white">
                  {result.score_breakdown.rule_score ?? 'n/a'}
                </div>
              </div>
              <div>
                <div className="text-slate-500">AI Score</div>
                <div className="font-mono text-white">
                  {result.score_breakdown.ai_score ?? 'n/a'}
                </div>
              </div>
              <div>
                <div className="text-slate-500">Floors Applied</div>
                <div className="font-mono text-white">
                  {result.score_breakdown.floors_applied.length > 0
                    ? result.score_breakdown.floors_applied.join(', ')
                    : 'None'}
                </div>
              </div>
              <div>
                <div className="text-slate-500">Qualifying Groups</div>
                <div className="font-mono text-white">
                  {result.score_breakdown.qualifying_group_count} (Gate:{' '}
                  {result.score_breakdown.critical_gate_met ? 'met' : 'not met'})
                </div>
              </div>
            </div>
          )}
        </div>
      </section>

      {/* §7.3.1 Extracted URLs with explicit "Check this link" action */}
      {result.scan_type !== 'url' && result.extracted_urls.length > 0 && (
        <section className="rounded-xl border border-slate-800 bg-[#0b1222] p-5">
          <h3 className="text-sm font-semibold text-white">
            Links found in message (not checked automatically)
          </h3>
          <p className="mt-1 text-xs text-slate-400">
            Text scans do not send extracted links to third-party reputation services automatically. Click
            &ldquo;Check this link&rdquo; to run a dedicated URL reputation &amp; domain-age scan (sends the
            stripped URL to configured reputation providers).
          </p>
          <ul className="mt-3 space-y-2">
            {result.extracted_urls.map((urlStr) => (
              <li
                key={urlStr}
                className="flex flex-col gap-2 rounded-lg border border-slate-800 bg-slate-950/70 p-3 sm:flex-row sm:items-center sm:justify-between"
              >
                <code className="break-all text-xs text-slate-200">{defangUrl(urlStr)}</code>
                {onCheckLink && (
                  <button
                    type="button"
                    disabled={isCheckingLink}
                    onClick={() => onCheckLink(urlStr)}
                    className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-indigo-500/40 bg-indigo-600/20 px-3 py-1.5 text-xs font-medium text-indigo-200 hover:bg-indigo-600/30 disabled:opacity-50"
                  >
                    <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{isCheckingLink ? 'Checking...' : 'Check this link'}</span>
                  </button>
                )}
              </li>
            ))}
          </ul>
        </section>
      )}

      {/* Red Flags / Evidence */}
      <section className="rounded-xl border border-slate-800 bg-[#0b1222] p-5">
        <h3 className="text-base font-semibold text-white">Warning Signs &amp; Evidence</h3>
        {result.indicators.length === 0 ? (
          <p className="mt-2 text-sm text-slate-400">
            No specific red-flag indicators were triggered in the completed checks.
          </p>
        ) : (
          <ul className="mt-3 space-y-3">
            {result.indicators.map((ind, idx) => (
              <li
                key={`${ind.type}-${idx}`}
                className="rounded-lg border border-slate-800 bg-slate-950/60 p-3.5"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-xs font-semibold uppercase tracking-wide text-indigo-300">
                      {ind.type.replace(/_/g, ' ')}
                    </span>
                    <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300">
                      {ind.severity}
                    </span>
                    <span className="rounded bg-slate-900 px-2 py-0.5 text-[11px] text-slate-400">
                      source: {ind.source}
                    </span>
                  </div>
                  {!ind.counted && (
                    <span className="text-[11px] text-slate-500">
                      Grouped ({ind.group}) — not double counted
                    </span>
                  )}
                </div>
                <p className="mt-1.5 text-sm text-slate-200">{ind.explanation}</p>
                <div className="mt-2 rounded bg-slate-900/90 px-2.5 py-1.5 text-xs text-slate-300">
                  <span className="text-slate-500">Evidence: </span>
                  <span className="font-mono break-all">&ldquo;{ind.evidence_snippet}&rdquo;</span>
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>

      {/* Recommended Actions */}
      <section className="rounded-xl border border-slate-800 bg-[#0b1222] p-5">
        <h3 className="text-base font-semibold text-white">Recommended Next Steps</h3>
        <ol className="mt-3 space-y-2.5">
          {result.recommendations.map((rec, idx) => (
            <li
              key={idx}
              className="flex items-start gap-3 rounded-lg border border-slate-800 bg-slate-950/50 p-3"
            >
              <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-indigo-600/20 text-xs font-bold text-indigo-300">
                {rec.priority}
              </span>
              <div>
                <div className="text-sm font-medium text-white">{rec.action}</div>
                <div className="mt-0.5 text-xs text-slate-400">{rec.reason}</div>
              </div>
            </li>
          ))}
        </ol>
      </section>

      {/* Already Acted? */}
      <IncidentGuidance />

      {/* Checks Performed & Limitations */}
      <section className="rounded-xl border border-slate-800 bg-[#0b1222] p-5">
        <h3 className="text-base font-semibold text-white">Checks Performed &amp; Limitations</h3>
        <div className="mt-3 grid gap-2.5 sm:grid-cols-2">
          {result.checks.map((chk) => {
            const badge = checkStatusBadge(chk)
            const Icon = badge.Icon
            return (
              <div
                key={chk.check_name}
                className="rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-slate-200">{chk.check_name}</span>
                  <span
                    className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] ${badge.className}`}
                  >
                    <Icon className="h-3 w-3" aria-hidden="true" />
                    <span>{badge.label}</span>
                  </span>
                </div>
                <p className="mt-1 text-slate-400">{chk.result_summary}</p>
                {chk.error_code && (
                  <p className="mt-1 font-mono text-[11px] text-amber-300/80">
                    Code: {chk.error_code}
                  </p>
                )}
                {chk.status === 'unavailable' && onRetry && (
                  <button
                    type="button"
                    onClick={onRetry}
                    className="mt-1.5 text-[11px] font-medium text-indigo-300 hover:underline"
                  >
                    Retry check
                  </button>
                )}
                {chk.details?.domain_age_days !== undefined && chk.details.domain_age_days !== null && (
                  <p className="mt-1 text-[11px] text-slate-300">
                    Registered {chk.details.domain_age_days} day(s) ago
                    {chk.details.registrar ? ` • Registrar: ${chk.details.registrar}` : ''}
                  </p>
                )}
                {chk.details?.provider_results && chk.details.provider_results.length > 0 && (
                  <ul className="mt-2 space-y-1 border-t border-slate-800 pt-2 text-[11px]">
                    {chk.details.provider_results.map((pr) => (
                      <li key={pr.provider} className="flex flex-wrap items-center justify-between gap-2 text-slate-300">
                        <span>
                          {pr.provider}: <span className="font-mono">{pr.verdict_raw}</span>
                          {pr.threat_type ? ` (${pr.threat_type})` : ''}
                        </span>
                        {pr.review_url && pr.review_url.startsWith('https://') && (
                          <a
                            href={pr.review_url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="inline-flex items-center gap-1 text-indigo-300 hover:underline"
                          >
                            <span>Report false positive / review</span>
                            <ExternalLink className="h-3 w-3" aria-hidden="true" />
                          </a>
                        )}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )
          })}
        </div>

        {result.limitations.length > 0 && (
          <div className="mt-4 border-t border-slate-800 pt-3">
            <div className="text-xs font-semibold uppercase tracking-wide text-slate-400">
              Limitations
            </div>
            <ul className="mt-1.5 list-disc space-y-1 pl-5 text-xs text-slate-300">
              {result.limitations.map((lim, idx) => (
                <li key={idx}>{lim}</li>
              ))}
            </ul>
          </div>
        )}
      </section>

      {!isAuthenticated && (
        <div className="flex flex-col items-start justify-between gap-3 rounded-xl border border-indigo-500/30 bg-indigo-950/20 p-4 sm:flex-row sm:items-center">
          <div className="text-xs text-slate-300">
            Guest scans are ephemeral and are not saved or cached. Sign in to keep private scan history.
          </div>
          <Link
            to="/auth"
            className="shrink-0 rounded-lg bg-indigo-600 px-3.5 py-2 text-xs font-medium text-white hover:bg-indigo-500"
          >
            Sign in to keep history
          </Link>
        </div>
      )}
    </div>
  )
}
