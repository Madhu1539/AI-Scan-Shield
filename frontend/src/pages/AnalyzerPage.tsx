import { useState, type FormEvent } from 'react'
import { AlertCircle, Globe, Loader2, Mail, MessageSquare, ShieldCheck, Trash2 } from 'lucide-react'
import { ApiClientError, api } from '../lib/api'
import type { AnalysisResult, AnalyzeContext } from '../types/api'
import { ResultPanel } from '../components/ResultPanel'

interface AnalyzerPageProps {
  token?: string | null
  isAuthenticated?: boolean
}

type Mode = 'text' | 'email' | 'url'

const MAX_TEXT_LENGTH = Number(import.meta.env.VITE_MAX_TEXT_LENGTH ?? 5000)

const DEMO_SAMPLES: {
  label: string
  mode: Mode
  context: AnalyzeContext
  value: string
}[] = [
  {
    label: 'Example: Hinglish KYC scam',
    mode: 'text',
    context: 'sms',
    value:
      'Dear customer, aapka SBI account aaj band ho jayega. Turant KYC update karein: http://sbi-kyc-update.xyz',
  },
  {
    label: 'Example: UPI QR cashback scam',
    mode: 'text',
    context: 'whatsapp',
    value:
      'Congratulations! You won Rs 5,000 cashback. Scan this QR code to receive money in your UPI account within 10 minutes.',
  },
  {
    label: 'Example: Digital arrest extortion',
    mode: 'text',
    context: 'other',
    value:
      'CBI Cyber Crime Cell: Digital arrest warrant issued against you for money laundering. Stay on video call and transfer funds to RBI safe account immediately.',
  },
  {
    label: 'Example: Benign bank alert',
    mode: 'text',
    context: 'sms',
    value: 'Your a/c XX1234 debited Rs 500 on 05-Dec. Never share OTP with anyone. -Bank',
  },
  {
    label: 'Example: Lookalike URL',
    mode: 'url',
    context: 'sms',
    value: 'http://sbi-kyc-update.xyz/verify',
  },
]

function extractHostnamePreview(raw: string): string | null {
  try {
    const parsed = new URL(raw.trim())
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return parsed.hostname
    }
    return null
  } catch {
    return null
  }
}

export function AnalyzerPage({ token = null, isAuthenticated = false }: AnalyzerPageProps) {
  const [mode, setMode] = useState<Mode>('text')
  const [textInput, setTextInput] = useState('')
  const [urlInput, setUrlInput] = useState('')
  const [context, setContext] = useState<AnalyzeContext | ''>('')
  const [language, setLanguage] = useState<'auto' | 'en' | 'hi' | 'hinglish'>('auto')
  const [loading, setLoading] = useState(false)
  const [errorMsg, setErrorMsg] = useState<{ message: string; requestId?: string } | null>(null)
  const [result, setResult] = useState<AnalysisResult | null>(null)

  const trimmedText = textInput.trim()
  const trimmedUrl = urlInput.trim()
  const parsedHostname = mode === 'url' ? extractHostnamePreview(trimmedUrl) : null

  const isInputValid =
    mode === 'url'
      ? parsedHostname !== null
      : trimmedText.length >= 10 && trimmedText.length <= MAX_TEXT_LENGTH

  const runCurrentAnalysis = async () => {
    if (loading || !isInputValid) return

    setLoading(true)
    setErrorMsg(null)
    try {
      let res: AnalysisResult
      if (mode === 'url') {
        res = await api.analyzeUrl(
          {
            url: trimmedUrl,
            context: context || null,
            language,
          },
          token,
        )
      } else {
        res = await api.analyzeText(
          {
            content: trimmedText,
            scan_type: mode,
            context: context || null,
            language,
          },
          token,
        )
      }
      setResult(res)
    } catch (err) {
      if (err instanceof ApiClientError) {
        setErrorMsg({
          message: err.body.message,
          requestId: err.body.request_id,
        })
      } else {
        setErrorMsg({
          message: 'Analysis could not be completed right now. Your input is preserved; please try again.',
        })
      }
    } finally {
      setLoading(false)
    }
  }

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    await runCurrentAnalysis()
  }

  const handleCheckExtractedLink = async (extractedUrl: string) => {
    if (loading) return
    setMode('url')
    setUrlInput(extractedUrl)
    setLoading(true)
    setErrorMsg(null)
    try {
      const res = await api.analyzeUrl(
        {
          url: extractedUrl,
          context: context || null,
          language,
        },
        token,
      )
      setResult(res)
    } catch (err) {
      if (err instanceof ApiClientError) {
        setErrorMsg({ message: err.body.message, requestId: err.body.request_id })
      } else {
        setErrorMsg({ message: 'URL check failed right now. Try again.' })
      }
    } finally {
      setLoading(false)
    }
  }

  const handleClear = () => {
    setTextInput('')
    setUrlInput('')
    setResult(null)
    setErrorMsg(null)
  }

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-800 bg-[#0b1222] p-6">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h1 className="text-2xl font-bold text-white">Scam Analyzer</h1>
            <p className="mt-1 text-sm text-slate-300">
              Assess suspicious messages, emails, offers, or links in English, Hindi, or Hinglish.
            </p>
          </div>
          <div className="inline-flex items-center gap-1.5 rounded-full border border-slate-700 bg-slate-900 px-3 py-1 text-xs text-slate-300">
            <ShieldCheck className="h-3.5 w-3.5 text-indigo-400" aria-hidden="true" />
            <span>Links are never opened automatically</span>
          </div>
        </div>

        {/* Mode Tabs (§5.2) */}
        <div
          className="mt-5 flex flex-wrap gap-2"
          role="tablist"
          aria-label="Analysis mode"
          onKeyDown={(e) => {
            const order: Mode[] = ['text', 'email', 'url']
            const idx = order.indexOf(mode)
            let nextIdx = idx
            if (e.key === 'ArrowRight') nextIdx = (idx + 1) % order.length
            else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + order.length) % order.length
            else if (e.key === 'Home') nextIdx = 0
            else if (e.key === 'End') nextIdx = order.length - 1
            else return
            e.preventDefault()
            const nextMode = order[nextIdx]
            setMode(nextMode)
            setErrorMsg(null)
            document.getElementById(`analyzer-tab-${nextMode}`)?.focus()
          }}
        >
          {[
            { id: 'text' as Mode, label: 'Text / Message', Icon: MessageSquare },
            { id: 'email' as Mode, label: 'Email Text', Icon: Mail },
            { id: 'url' as Mode, label: 'Website URL', Icon: Globe },
          ].map(({ id, label, Icon }) => (
            <button
              key={id}
              id={`analyzer-tab-${id}`}
              type="button"
              role="tab"
              aria-selected={mode === id}
              aria-controls="analyzer-tabpanel"
              tabIndex={mode === id ? 0 : -1}
              onClick={() => {
                setMode(id)
                setErrorMsg(null)
              }}
              className={`inline-flex items-center gap-2 rounded-lg border px-4 py-2 text-sm font-medium transition-colors ${
                mode === id
                  ? 'border-indigo-500 bg-indigo-600/20 text-indigo-200'
                  : 'border-slate-700 bg-slate-900/60 text-slate-300 hover:bg-slate-800 hover:text-white'
              }`}
            >
              <Icon className="h-4 w-4" aria-hidden="true" />
              <span>{label}</span>
            </button>
          ))}
        </div>

        <div id="analyzer-tabpanel" role="tabpanel" aria-labelledby={`analyzer-tab-${mode}`}>
          <form onSubmit={handleSubmit} className="mt-5 space-y-4">
            {mode === 'url' ? (
              <div>
                <label htmlFor="url-input" className="block text-sm font-medium text-slate-200">
                  Suspicious website URL (http:// or https://)
                </label>
                <input
                  id="url-input"
                  type="text"
                  inputMode="url"
                  value={urlInput}
                  onChange={(e) => setUrlInput(e.target.value)}
                  placeholder="https://example-login-check.xyz/verify"
                  className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-indigo-500 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-indigo-400"
                />
                <div className="mt-1.5 flex items-center justify-between text-xs text-slate-400">
                  <span>
                    {parsedHostname
                      ? `Parsed hostname (text only): ${parsedHostname}`
                      : 'Enter a valid http:// or https:// URL'}
                  </span>
                </div>
              </div>
            ) : (
              <div>
                <label htmlFor="text-input" className="block text-sm font-medium text-slate-200">
                  {mode === 'email' ? 'Paste suspicious email body' : 'Paste suspicious SMS, WhatsApp, or message'}
                </label>
                <textarea
                  id="text-input"
                  rows={5}
                  value={textInput}
                  onChange={(e) => setTextInput(e.target.value)}
                  placeholder="Paste the message text here..."
                  className="mt-1.5 w-full rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-indigo-500 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-indigo-400"
                />
              <div className="mt-1.5 flex items-center justify-between text-xs">
                <span className={trimmedText.length > MAX_TEXT_LENGTH ? 'text-red-400' : 'text-slate-400'}>
                  {trimmedText.length.toLocaleString()} / {MAX_TEXT_LENGTH.toLocaleString()} characters
                  {trimmedText.length > 0 && trimmedText.length < 10 ? ' (minimum 10 characters)' : ''}
                </span>
                {(textInput || result) && (
                  <button
                    type="button"
                    onClick={handleClear}
                    className="inline-flex items-center gap-1 text-slate-400 hover:text-white"
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Clear</span>
                  </button>
                )}
              </div>
            </div>
          )}

          {/* Optional Context & Language Override */}
          <div className="grid gap-3 sm:grid-cols-2">
            <div>
              <label htmlFor="context-select" className="block text-xs font-medium text-slate-300">
                Where did you receive it? (optional)
              </label>
              <select
                id="context-select"
                value={context}
                onChange={(e) => setContext(e.target.value as AnalyzeContext | '')}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              >
                <option value="">Not specified</option>
                <option value="sms">SMS</option>
                <option value="whatsapp">WhatsApp</option>
                <option value="email">Email</option>
                <option value="social">Social Media</option>
                <option value="job">Job Offer</option>
                <option value="shopping">Shopping</option>
                <option value="payment">Payment / UPI</option>
                <option value="other">Other</option>
              </select>
            </div>
            <div>
              <label htmlFor="language-select" className="block text-xs font-medium text-slate-300">
                Language
              </label>
              <select
                id="language-select"
                value={language}
                onChange={(e) =>
                  setLanguage(e.target.value as 'auto' | 'en' | 'hi' | 'hinglish')
                }
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              >
                <option value="auto">Auto-detect (EN / HI / Hinglish)</option>
                <option value="en">English</option>
                <option value="hi">Hindi</option>
                <option value="hinglish">Hinglish</option>
              </select>
            </div>
          </div>

          {/* Demo Examples (labeled & user-triggered only, §5.2) */}
          <div>
            <div className="text-xs font-medium text-slate-400">
              Demo samples (for testing — loaded only when clicked):
            </div>
            <div className="mt-1.5 flex flex-wrap gap-2">
              {DEMO_SAMPLES.map((sample) => (
                <button
                  key={sample.label}
                  type="button"
                  onClick={() => {
                    setMode(sample.mode)
                    setContext(sample.context)
                    if (sample.mode === 'url') {
                      setUrlInput(sample.value)
                    } else {
                      setTextInput(sample.value)
                    }
                    setErrorMsg(null)
                  }}
                  className="rounded-md border border-slate-700/80 bg-slate-900/70 px-2.5 py-1 text-xs text-slate-300 hover:border-indigo-500/50 hover:text-white"
                >
                  {sample.label}
                </button>
              ))}
            </div>
          </div>

          {/* Privacy Notice & Submit CTA */}
          <div className="flex flex-col gap-3 border-t border-slate-800 pt-4 sm:flex-row sm:items-center sm:justify-between">
            <p className="text-xs text-slate-400 max-w-xl">
              {mode === 'url'
                ? 'URL scans send the stripped URL to configured reputation/RDAP providers without opening the page.'
                : 'Text scans analyze content with deterministic rules and our backend AI provider. Embedded links are not checked automatically.'}{' '}
              {!isAuthenticated && 'Guest scans are ephemeral and are not stored.'}
            </p>
            <button
              type="submit"
              disabled={!isInputValid || loading}
              className="inline-flex shrink-0 items-center justify-center gap-2 rounded-lg bg-indigo-600 px-5 py-2.5 text-sm font-semibold text-white hover:bg-indigo-500 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {loading && <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />}
              <span>{loading ? 'Analyzing...' : 'Analyze Content'}</span>
            </button>
          </div>
        </form>
        </div>

        {errorMsg && (
          <div
            role="alert"
            className="mt-4 flex items-start justify-between gap-3 rounded-lg border border-red-700/60 bg-red-950/50 p-4 text-sm text-red-100"
          >
            <div className="flex items-start gap-2.5">
              <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-red-400" aria-hidden="true" />
              <div>
                <div>{errorMsg.message}</div>
                {errorMsg.requestId && (
                  <div className="mt-1 text-xs text-red-200/80">
                    Request ID: <code>{errorMsg.requestId}</code>
                  </div>
                )}
              </div>
            </div>
          </div>
        )}
      </div>

      {result && (
        <ResultPanel
          result={result}
          isAuthenticated={isAuthenticated}
          onAnalyzeAnother={handleClear}
          onRetry={runCurrentAnalysis}
          onAddContext={() => {
            document.getElementById(mode === 'url' ? 'url-input' : 'text-input')?.focus()
          }}
          onCheckLink={handleCheckExtractedLink}
          isCheckingLink={loading}
        />
      )}
    </div>
  )
}
