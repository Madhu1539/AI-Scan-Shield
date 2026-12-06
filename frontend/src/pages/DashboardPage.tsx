import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { AlertCircle, ArrowRight, BarChart3, Info, Search, ShieldAlert } from 'lucide-react'
import { api } from '../lib/api'
import { RiskBadge } from '../components/RiskBadge'
import type { DashboardSummaryResponse } from '../types/api'

interface DashboardPageProps {
  token?: string | null
  displayName?: string | null
}

export function DashboardPage({ token, displayName }: DashboardPageProps) {
  const [data, setData] = useState<DashboardSummaryResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const load = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true)
      setError(null)
      try {
        const res = await api.getDashboardSummary(token, signal)
        if (!signal?.aborted) setData(res)
      } catch (err) {
        if (err instanceof DOMException && err.name === 'AbortError') return
        if (!signal?.aborted) setError('Could not load dashboard metrics right now.')
      } finally {
        if (!signal?.aborted) setLoading(false)
      }
    },
    [token],
  )

  useEffect(() => {
    const controller = new AbortController()
    void load(controller.signal)
    return () => controller.abort()
  }, [load])

  return (
    <div className="space-y-6">
      <section className="flex flex-col gap-4 rounded-xl border border-slate-800 bg-[#0b1222] p-6 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">
            {displayName ? `Welcome back, ${displayName}` : 'Overview Dashboard'}
          </h1>
          <p className="mt-1 text-sm text-slate-300">
            Check before you trust. Metrics below reflect your own stored scan assessments.
          </p>
        </div>
        <Link
          to="/"
          className="inline-flex shrink-0 items-center gap-2 rounded-lg bg-indigo-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-indigo-500"
        >
          <Search className="h-4 w-4" aria-hidden="true" />
          <span>Analyze a suspicious message or URL</span>
        </Link>
      </section>

      {loading && (
        <div className="rounded-xl border border-slate-800 bg-[#0b1222] p-6 text-sm text-slate-400">
          Loading your dashboard summary...
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="flex items-center justify-between rounded-xl border border-red-700/60 bg-red-950/40 p-4 text-sm text-red-100"
        >
          <div className="flex items-center gap-2">
            <AlertCircle className="h-4 w-4 text-red-400" aria-hidden="true" />
            <span>{error}</span>
          </div>
          <button
            type="button"
            onClick={() => void load()}
            className="rounded-lg border border-red-500/50 px-3 py-1 text-xs font-medium hover:bg-red-900/40"
          >
            Retry
          </button>
        </div>
      )}

      {data && data.total_scans === 0 && (
        <section className="rounded-xl border border-slate-800 bg-[#0b1222] p-6 text-center">
          <Info className="mx-auto h-8 w-8 text-indigo-400" aria-hidden="true" />
          <h2 className="mt-3 text-lg font-semibold text-white">No saved scans yet</h2>
          <p className="mt-1 text-sm text-slate-400">
            Run your first scan in the Scam Analyzer to see your assessment metrics, category trends, and history.
          </p>
          <Link
            to="/"
            className="mt-4 inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-500"
          >
            <span>Start your first scan</span>
            <ArrowRight className="h-4 w-4" aria-hidden="true" />
          </Link>
        </section>
      )}

      {data && data.total_scans > 0 && (
        <>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-xl border border-slate-800 bg-[#0b1222] p-5">
              <div className="text-xs font-medium text-slate-400">Total Scans</div>
              <div className="mt-2 text-3xl font-bold text-white tabular-nums">{data.total_scans}</div>
            </div>
            <div className="rounded-xl border border-slate-800 bg-[#0b1222] p-5">
              <div className="text-xs font-medium text-slate-400">
                High / Critical Risk Assessments
              </div>
              <div className="mt-2 flex items-center gap-2 text-3xl font-bold text-orange-300 tabular-nums">
                <ShieldAlert className="h-6 w-6 text-orange-400" aria-hidden="true" />
                <span>{data.high_critical_count}</span>
              </div>
            </div>
            <div className="rounded-xl border border-slate-800 bg-[#0b1222] p-5">
              <div className="text-xs font-medium text-slate-400">
                Low-Risk Assessments (not verified safe)
              </div>
              <div className="mt-2 text-3xl font-bold text-sky-300 tabular-nums">
                {data.low_risk_count}
              </div>
            </div>
            <div className="rounded-xl border border-slate-800 bg-[#0b1222] p-5">
              <div className="text-xs font-medium text-slate-400">Unable to Assess</div>
              <div className="mt-2 text-3xl font-bold text-slate-300 tabular-nums">
                {data.unable_to_assess_count}
              </div>
            </div>
          </div>

          <div className="grid gap-6 lg:grid-cols-3">
            <section className="rounded-xl border border-slate-800 bg-[#0b1222] p-5 lg:col-span-2">
              <div className="flex items-center justify-between">
                <h2 className="text-base font-semibold text-white">Recent Activity</h2>
                <Link to="/history" className="text-xs text-indigo-300 hover:text-indigo-200">
                  View all history
                </Link>
              </div>
              <ul className="mt-3 divide-y divide-slate-800">
                {data.recent_scans.map((scan) => (
                  <li key={scan.scan_id} className="py-3">
                    <Link
                      to={`/history?scan=${encodeURIComponent(scan.scan_id)}`}
                      className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between hover:opacity-90"
                    >
                      <div className="min-w-0">
                        <div className="truncate text-sm font-medium text-slate-200">
                          {scan.safe_preview}
                        </div>
                        <div className="mt-0.5 text-xs text-slate-400">
                          {new Date(scan.created_at).toLocaleString()} • {scan.scan_type.toUpperCase()} •{' '}
                          {scan.primary_category.replace(/_/g, ' ')}
                        </div>
                      </div>
                      <RiskBadge level={scan.risk_level} score={scan.risk_score} />
                    </Link>
                  </li>
                ))}
              </ul>
            </section>

            <section className="space-y-4 rounded-xl border border-slate-800 bg-[#0b1222] p-5">
              <div className="flex items-center gap-2">
                <BarChart3 className="h-4 w-4 text-indigo-400" aria-hidden="true" />
                <h2 className="text-base font-semibold text-white">Your Category Breakdown</h2>
              </div>
              <ul className="space-y-2.5 text-xs">
                {data.category_breakdown.map((item) => (
                  <li key={item.category} className="flex items-center justify-between">
                    <span className="capitalize text-slate-300">
                      {item.category.replace(/_/g, ' ')}
                    </span>
                    <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-slate-200">
                      {item.count}
                    </span>
                  </li>
                ))}
              </ul>
              <div className="border-t border-slate-800 pt-3 text-xs text-slate-400">
                <div className="font-semibold text-slate-200">Safety Tip</div>
                <p className="mt-1">
                  You never need to scan a QR code or enter your UPI PIN to receive money.{' '}
                  <Link to="/prevention" className="text-indigo-300 hover:underline">
                    Read prevention guide
                  </Link>
                </p>
              </div>
            </section>
          </div>
        </>
      )}
    </div>
  )
}
