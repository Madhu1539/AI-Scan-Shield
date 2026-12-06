import { useEffect, useState } from 'react'
import { AlertCircle, BookOpen, CheckSquare, ExternalLink, PhoneCall } from 'lucide-react'
import { api } from '../lib/api'
import type { AwarenessArticle } from '../types/api'

const CHECKLISTS = [
  {
    title: 'Before You Click a Link',
    items: [
      'Check the exact domain name (for example, sbi.co.in vs sbi-kyc-update.xyz).',
      'Be cautious of urgent SMS/WhatsApp notices claiming your account or SIM will be blocked today.',
      'Open the official bank/service app or type the official domain yourself instead of tapping links.',
    ],
  },
  {
    title: 'Before You Pay or Scan a QR',
    items: [
      'Scanning a QR code or entering your UPI PIN is ONLY for sending money, never receiving.',
      'Legitimate employers, lotteries, and parcel couriers do not ask for upfront registration or customs fees.',
      'Never transfer money to a "safe account" or "RBI verification account" during a call.',
    ],
  },
  {
    title: 'Before You Share Information',
    items: [
      'Never share OTPs, ATM/UPI PINs, CVVs, or netbanking passwords with anyone—even if they claim to be bank staff.',
      'Never install .apk files or remote-access apps (AnyDesk, TeamViewer) requested by callers.',
    ],
  },
]

const INDIA_REPORTING = [
  {
    name: 'National Cyber Crime Helpline — 1930',
    desc: 'Call immediately for financial/UPI fraud to improve the chance of freezing disputed funds.',
    url: 'https://cybercrime.gov.in/',
    verifiedDate: '2026-12-06',
  },
  {
    name: 'National Cyber Crime Reporting Portal (cybercrime.gov.in)',
    desc: 'File online cybercrime complaints with transaction IDs, screenshots, and sender details.',
    url: 'https://cybercrime.gov.in/',
    verifiedDate: '2026-12-06',
  },
  {
    name: 'Sanchar Saathi / Chakshu (Department of Telecommunications)',
    desc: 'Report suspected fraud calls, SMS, and WhatsApp communications.',
    url: 'https://sancharsaathi.gov.in/',
    verifiedDate: '2026-12-06',
  },
]

export function PreventionPage() {
  const [articles, setArticles] = useState<AwarenessArticle[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const loadArticles = async () => {
    setLoading(true)
    setError(null)
    try {
      const res = await api.getAwareness()
      setArticles(res)
    } catch {
      setError('Could not load awareness articles right now.')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    void loadArticles()
  }, [])

  return (
    <div className="space-y-8">
      <section className="rounded-xl border border-slate-800 bg-[#0b1222] p-6">
        <div className="flex items-center gap-2.5">
          <BookOpen className="h-6 w-6 text-indigo-400" aria-hidden="true" />
          <h1 className="text-2xl font-bold text-white">Scam Prevention &amp; India Reporting Guide</h1>
        </div>
        <p className="mt-1 text-sm text-slate-300">
          Practical checklists, common Indian scam patterns, and official reporting channels.
        </p>
      </section>

      {/* Checklists (§5.5) */}
      <section className="grid gap-4 md:grid-cols-3">
        {CHECKLISTS.map((box) => (
          <div key={box.title} className="rounded-xl border border-slate-800 bg-[#0b1222] p-5">
            <div className="flex items-center gap-2 text-sm font-semibold text-white">
              <CheckSquare className="h-4 w-4 text-indigo-400" aria-hidden="true" />
              <h2>{box.title}</h2>
            </div>
            <ul className="mt-3 list-disc space-y-2 pl-5 text-xs leading-relaxed text-slate-300">
              {box.items.map((item, idx) => (
                <li key={idx}>{item}</li>
              ))}
            </ul>
          </div>
        ))}
      </section>

      {/* Awareness Topics from Backend */}
      <section className="space-y-4">
        <h2 className="text-lg font-semibold text-white">Common Scam Patterns in India</h2>
        {loading && (
          <div className="rounded-xl border border-slate-800 bg-[#0b1222] p-5 text-sm text-slate-400">
            Loading educational guides...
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
              onClick={loadArticles}
              className="rounded-lg border border-red-500/50 px-3 py-1 text-xs font-medium"
            >
              Retry
            </button>
          </div>
        )}
        <div className="grid gap-4 md:grid-cols-2">
          {articles.map((art) => (
            <article key={art.id} className="rounded-xl border border-slate-800 bg-[#0b1222] p-5">
              <div className="text-[11px] font-semibold uppercase tracking-wide text-indigo-300">
                {art.topic.replace(/_/g, ' ')}
              </div>
              <h3 className="mt-1 text-base font-semibold text-white">{art.title}</h3>
              <p className="mt-2 text-xs leading-relaxed text-slate-300">{art.body}</p>
              <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800 pt-3 text-[11px] text-slate-400">
                <span>Source date: {art.source_date ?? art.updated_at}</span>
                {art.source_url && (
                  <a
                    href={art.source_url}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-1 text-indigo-300 hover:underline"
                  >
                    <span>Official reference</span>
                    <ExternalLink className="h-3 w-3" aria-hidden="true" />
                  </a>
                )}
              </div>
            </article>
          ))}
        </div>
      </section>

      {/* India Reporting Guidance (§10) */}
      <section className="rounded-xl border border-slate-800 bg-[#0b1222] p-6">
        <div className="flex items-center gap-2">
          <PhoneCall className="h-5 w-5 text-amber-400" aria-hidden="true" />
          <h2 className="text-lg font-semibold text-white">Official India Reporting Resources</h2>
        </div>
        <p className="mt-1 text-xs text-slate-400">
          AI Scam Shield never submits complaints automatically. Use these official channels directly (verify current details before filing).
        </p>
        <div className="mt-4 grid gap-4 md:grid-cols-3">
          {INDIA_REPORTING.map((res) => (
            <div key={res.name} className="rounded-lg border border-slate-800 bg-slate-950/60 p-4 text-xs">
              <div className="font-semibold text-white">{res.name}</div>
              <p className="mt-1.5 text-slate-300">{res.desc}</p>
              <div className="mt-3 flex items-center justify-between text-[11px] text-slate-400">
                <span>Last verified on {res.verifiedDate}</span>
                <a
                  href={res.url}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-indigo-300 hover:underline"
                >
                  Open portal
                </a>
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  )
}
