import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { AlertCircle, TrendingUp } from 'lucide-react'
import { api } from '../lib/api'
import type { DashboardSummaryResponse } from '../types/api'

interface InsightsPageProps {
  token?: string | null
}

export function InsightsPage({ token }: InsightsPageProps) {
  const [data, setData] = useState<DashboardSummaryResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    const controller = new AbortController()
    setLoading(true)
    api
      .getDashboardSummary(token, controller.signal)
      .then((res) => {
        if (!controller.signal.aborted) setData(res)
      })
      .catch((err) => {
        if (err instanceof DOMException && err.name === 'AbortError') return
        if (!controller.signal.aborted) setError('Could not load your scan insights right now.')
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false)
      })
    return () => controller.abort()
  }, [token])

  return (
    <div className="space-y-6">
      <section className="rounded-xl border border-slate-800 bg-[#0b1222] p-6">
        <div className="flex items-center gap-2.5">
          <TrendingUp className="h-6 w-6 text-indigo-400" aria-hidden="true" />
          <h1 className="text-2xl font-bold text-white">Threat Insights (Your Scan Trends)</h1>
        </div>
        <p className="mt-1 text-sm text-slate-300">
          Category distribution from your own saved assessments. These figures reflect only your
          account&rsquo;s scans and are not national or global cybercrime statistics.
        </p>
      </section>

      {loading && (
        <div className="rounded-xl border border-slate-800 bg-[#0b1222] p-6 text-sm text-slate-400">
          Loading insights...
        </div>
      )}

      {error && (
        <div role="alert" className="flex items-center gap-2 rounded-xl border border-red-700/60 bg-red-950/40 p-4 text-sm text-red-100">
          <AlertCircle className="h-4 w-4 text-red-400" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {data && data.total_scans === 0 && (
        <div className="rounded-xl border border-slate-800 bg-[#0b1222] p-6 text-sm text-slate-300">
          Not enough data yet.{' '}
          <Link to="/" className="text-indigo-300 hover:underline">
            Analyze a message or URL
          </Link>{' '}
          to start seeing your personal category trends.
        </div>
      )}

      {data && data.total_scans > 0 && (
        <section className="rounded-xl border border-slate-800 bg-[#0b1222] p-6">
          <h2 className="text-base font-semibold text-white">Category Distribution</h2>
          <div className="mt-4 space-y-3">
            {data.category_breakdown.map((item) => {
              const pct = Math.round((item.count / data.total_scans) * 100)
              return (
                <div key={item.category} className="space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="capitalize text-slate-200">
                      {item.category.replace(/_/g, ' ')}
                    </span>
                    <span className="font-mono text-slate-400">
                      {item.count} ({pct}%)
                    </span>
                  </div>
                  <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800">
                    <div
                      className="h-full rounded-full bg-indigo-500"
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              )
            })}
          </div>
        </section>
      )}
    </div>
  )
}
