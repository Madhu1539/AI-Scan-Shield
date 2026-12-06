import { useCallback, useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { AlertCircle, ArrowLeft, History, Search, Trash2 } from 'lucide-react'
import { ApiClientError, api } from '../lib/api'
import { ResultPanel } from '../components/ResultPanel'
import { RiskBadge } from '../components/RiskBadge'
import type {
  RiskLevel,
  ScanDetailResponse,
  ScanListResponse,
  ScanType,
} from '../types/api'

interface HistoryPageProps {
  token?: string | null
  retentionDays: number
}

export function HistoryPage({ token, retentionDays }: HistoryPageProps) {
  const [searchParams, setSearchParams] = useSearchParams()
  const selectedScanId = searchParams.get('scan')

  const [list, setList] = useState<ScanListResponse | null>(null)
  const [detail, setDetail] = useState<ScanDetailResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const [query, setQuery] = useState('')
  const [riskFilter, setRiskFilter] = useState<RiskLevel | ''>('')
  const [typeFilter, setTypeFilter] = useState<ScanType | ''>('')
  const [page, setPage] = useState(1)
  const [confirmClearAll, setConfirmClearAll] = useState(false)
  const [pendingDeleteId, setPendingDeleteId] = useState<string | null>(null)

  // Feedback state
  const [fbRating, setFbRating] = useState('seems_unsafe')
  const [fbComment, setFbComment] = useState('')
  const [fbConsent, setFbConsent] = useState(false)
  const [fbMsg, setFbMsg] = useState<string | null>(null)

  const loadList = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true)
      setError(null)
      try {
        const params = new URLSearchParams({ page: String(page), page_size: '20' })
        if (query.trim()) params.set('q', query.trim())
        if (riskFilter) params.set('risk_level', riskFilter)
        if (typeFilter) params.set('input_type', typeFilter)
        const res = await api.getScans(token, params, signal)
        if (!signal?.aborted) {
          setList(res)
        }
      } catch (err) {
        if (err instanceof DOMException && err.name === 'AbortError') return
        if (!signal?.aborted) {
          setError('Could not load scan history.')
        }
      } finally {
        if (!signal?.aborted) {
          setLoading(false)
        }
      }
    },
    [token, page, query, riskFilter, typeFilter],
  )

  useEffect(() => {
    const controller = new AbortController()
    setPendingDeleteId(null)
    if (!selectedScanId) {
      setDetail(null)
      void loadList(controller.signal)
    } else {
      setLoading(true)
      setError(null)
      api
        .getScanDetail(token, selectedScanId, controller.signal)
        .then((res) => {
          if (!controller.signal.aborted) setDetail(res)
        })
        .catch((err) => {
          if (err instanceof DOMException && err.name === 'AbortError') return
          if (!controller.signal.aborted) setError('Scan not found or access denied.')
        })
        .finally(() => {
          if (!controller.signal.aborted) setLoading(false)
        })
    }
    return () => controller.abort()
  }, [selectedScanId, token, loadList])

  const handleConfirmDeleteOne = async (scanId: string) => {
    try {
      await api.deleteScan(token, scanId)
      setPendingDeleteId(null)
      if (selectedScanId === scanId) {
        setSearchParams({})
      } else {
        await loadList()
      }
    } catch {
      setError('Failed to delete the scan. Please try again.')
    }
  }

  const handleClearAll = async () => {
    try {
      await api.clearScans(token)
      setConfirmClearAll(false)
      await loadList()
    } catch {
      setError('Failed to clear scan history.')
    }
  }

  const handleFeedback = async (scanId: string) => {
    if (!fbConsent) {
      setFbMsg('Please confirm consent before submitting feedback.')
      return
    }
    try {
      await api.submitFeedback(token, scanId, {
        rating: fbRating,
        comment: fbComment.trim() || undefined,
        consent: fbConsent,
      })
      setFbMsg('Thank you — feedback recorded (redacted).')
      setFbComment('')
    } catch (err) {
      setFbMsg(err instanceof ApiClientError ? err.body.message : 'Could not save feedback.')
    }
  }

  if (selectedScanId && detail) {
    return (
      <div className="space-y-5">
        <div className="flex items-center justify-between">
          <button
            type="button"
            onClick={() => setSearchParams({})}
            className="inline-flex items-center gap-1.5 text-sm text-indigo-300 hover:text-indigo-200"
          >
            <ArrowLeft className="h-4 w-4" aria-hidden="true" />
            <span>Back to Scan History</span>
          </button>
          {pendingDeleteId === detail.scan_id ? (
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => handleConfirmDeleteOne(detail.scan_id)}
                className="rounded-lg bg-red-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-red-500"
              >
                Confirm delete
              </button>
              <button
                type="button"
                onClick={() => setPendingDeleteId(null)}
                className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-300"
              >
                Cancel
              </button>
            </div>
          ) : (
            <button
              type="button"
              onClick={() => setPendingDeleteId(detail.scan_id)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-red-700/60 bg-red-950/40 px-3 py-1.5 text-xs font-medium text-red-200 hover:bg-red-900/50"
            >
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Delete scan</span>
            </button>
          )}
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#0b1222] p-4 text-xs text-slate-300">
          <div>
            <span className="text-slate-500">Redacted preview: </span>
            <span>{detail.safe_preview}</span>
          </div>
          <div className="mt-1 text-slate-500">
            Saved on {new Date(detail.created_at).toLocaleString()}
          </div>
        </div>

        <ResultPanel
          result={detail.result}
          isAuthenticated
          onAnalyzeAnother={() => setSearchParams({})}
        />

        {/* Optional Feedback (§5.3, FR-16) */}
        <section className="rounded-xl border border-slate-800 bg-[#0b1222] p-5 space-y-3">
          <h3 className="text-sm font-semibold text-white">Optional Assessment Feedback</h3>
          <div className="flex flex-wrap gap-3">
            <select
              aria-label="Feedback rating"
              value={fbRating}
              onChange={(e) => setFbRating(e.target.value)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
            >
              <option value="seems_unsafe">This seems unsafe</option>
              <option value="looks_genuine">This looks genuine</option>
              <option value="helpful">Explanation was helpful</option>
              <option value="not_helpful">Explanation was not helpful</option>
            </select>
            <input
              type="text"
              maxLength={500}
              value={fbComment}
              onChange={(e) => setFbComment(e.target.value)}
              placeholder="Optional comment (sensitive numbers/emails are redacted)"
              className="flex-1 min-w-[200px] rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-white"
            />
          </div>
          <label className="flex items-center gap-2 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={fbConsent}
              onChange={(e) => setFbConsent(e.target.checked)}
            />
            <span>I consent to storing this redacted feedback to help review quality.</span>
          </label>
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => handleFeedback(detail.scan_id)}
              className="rounded-lg bg-indigo-600 px-3.5 py-1.5 text-xs font-medium text-white hover:bg-indigo-500"
            >
              Submit feedback
            </button>
            {fbMsg && <span className="text-xs text-sky-300">{fbMsg}</span>}
          </div>
        </section>
      </div>
    )
  }

  return (
    <div className="space-y-6">
      <section className="flex flex-col gap-3 rounded-xl border border-slate-800 bg-[#0b1222] p-6 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <div className="flex items-center gap-2">
            <History className="h-5 w-5 text-indigo-400" aria-hidden="true" />
            <h1 className="text-2xl font-bold text-white">Scan History</h1>
          </div>
          <p className="mt-1 text-xs text-slate-400">
            Only redacted previews and assessment metadata are stored (auto-expires after {retentionDays}{' '}
            days). Change retention in Settings.
          </p>
        </div>
        {list && list.total > 0 && (
          <div>
            {!confirmClearAll ? (
              <button
                type="button"
                onClick={() => setConfirmClearAll(true)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-red-700/60 bg-red-950/30 px-3 py-2 text-xs font-medium text-red-200 hover:bg-red-900/40"
              >
                <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Clear all history</span>
              </button>
            ) : (
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleClearAll}
                  className="rounded-lg bg-red-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-red-500"
                >
                  Confirm delete all
                </button>
                <button
                  type="button"
                  onClick={() => setConfirmClearAll(false)}
                  className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-300"
                >
                  Cancel
                </button>
              </div>
            )}
          </div>
        )}
      </section>

      {/* Search & Filters */}
      <div className="grid gap-3 rounded-xl border border-slate-800 bg-[#0b1222] p-4 sm:grid-cols-3">
        <div className="relative">
          <Search className="absolute left-3 top-2.5 h-4 w-4 text-slate-500" aria-hidden="true" />
          <input
            type="search"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value)
              setPage(1)
            }}
            placeholder="Search preview or category..."
            className="w-full rounded-lg border border-slate-700 bg-slate-950 py-2 pl-9 pr-3 text-xs text-white"
          />
        </div>
        <select
          aria-label="Filter by risk level"
          value={riskFilter}
          onChange={(e) => {
            setRiskFilter(e.target.value as RiskLevel | '')
            setPage(1)
          }}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
        >
          <option value="">All risk levels</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="unable_to_assess">Unable to assess</option>
        </select>
        <select
          aria-label="Filter by scan type"
          value={typeFilter}
          onChange={(e) => {
            setTypeFilter(e.target.value as ScanType | '')
            setPage(1)
          }}
          className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
        >
          <option value="">All types</option>
          <option value="text">Text</option>
          <option value="email">Email</option>
          <option value="url">URL</option>
        </select>
      </div>

      {error && (
        <div role="alert" className="flex items-center gap-2 rounded-xl border border-red-700/60 bg-red-950/40 p-4 text-sm text-red-100">
          <AlertCircle className="h-4 w-4 text-red-400" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {loading && (
        <div className="rounded-xl border border-slate-800 bg-[#0b1222] p-6 text-sm text-slate-400">
          Loading scan history...
        </div>
      )}

      {!loading && list && list.items.length === 0 && (
        <div className="rounded-xl border border-slate-800 bg-[#0b1222] p-8 text-center">
          <p className="text-sm text-slate-300">No scans match your history filters yet.</p>
          <Link
            to="/"
            className="mt-3 inline-block rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-500"
          >
            Start a new scan
          </Link>
        </div>
      )}

      {!loading && list && list.items.length > 0 && (
        <div className="space-y-3">
          {list.items.map((item) => (
            <div
              key={item.scan_id}
              className="flex flex-col gap-3 rounded-xl border border-slate-800 bg-[#0b1222] p-4 sm:flex-row sm:items-center sm:justify-between"
            >
              <Link
                to={`/history?scan=${encodeURIComponent(item.scan_id)}`}
                className="min-w-0 flex-1 space-y-1 hover:opacity-90"
              >
                <div className="truncate text-sm font-medium text-white">{item.safe_preview}</div>
                <div className="text-xs text-slate-400">
                  {new Date(item.created_at).toLocaleString()} • {item.scan_type.toUpperCase()} •{' '}
                  {item.primary_category.replace(/_/g, ' ')} • status: {item.status}
                </div>
              </Link>
              <div className="flex items-center gap-3 shrink-0">
                <RiskBadge level={item.risk_level} score={item.risk_score} />
                {pendingDeleteId === item.scan_id ? (
                  <div className="flex items-center gap-1.5">
                    <button
                      type="button"
                      onClick={() => handleConfirmDeleteOne(item.scan_id)}
                      className="rounded-md bg-red-600 px-2.5 py-1 text-xs font-semibold text-white hover:bg-red-500"
                    >
                      Confirm
                    </button>
                    <button
                      type="button"
                      onClick={() => setPendingDeleteId(null)}
                      className="rounded-md border border-slate-700 px-2.5 py-1 text-xs text-slate-300"
                    >
                      Cancel
                    </button>
                  </div>
                ) : (
                  <button
                    type="button"
                    onClick={() => setPendingDeleteId(item.scan_id)}
                    aria-label={`Delete scan ${item.scan_id}`}
                    className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-red-300"
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                )}
              </div>
            </div>
          ))}
          {list.total > list.page_size && (
            <div className="flex items-center justify-between rounded-xl border border-slate-800 bg-[#0b1222] px-4 py-3 text-xs text-slate-300">
              <span>
                Page {list.page} of {Math.ceil(list.total / list.page_size)} ({list.total} total)
              </span>
              <div className="flex gap-2">
                <button
                  type="button"
                  disabled={page <= 1}
                  onClick={() => setPage((p) => Math.max(1, p - 1))}
                  className="rounded-lg border border-slate-700 px-3 py-1.5 hover:bg-slate-800 disabled:opacity-40"
                >
                  Previous
                </button>
                <button
                  type="button"
                  disabled={page >= Math.ceil(list.total / list.page_size)}
                  onClick={() => setPage((p) => p + 1)}
                  className="rounded-lg border border-slate-700 px-3 py-1.5 hover:bg-slate-800 disabled:opacity-40"
                >
                  Next
                </button>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
