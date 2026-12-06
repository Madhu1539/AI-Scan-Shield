import { useState, type FormEvent } from 'react'
import { Navigate } from 'react-router-dom'
import { AlertCircle, CheckCircle2, Info, Lock } from 'lucide-react'
import { useAuth } from '../context/AuthContext'
import { isSupabaseConfigured, supabase } from '../lib/supabase'

type AuthTab = 'signin' | 'signup' | 'reset'

export function AuthPage() {
  const { isAuthenticated, authError, clearAuthError } = useAuth()
  const [tab, setTab] = useState<AuthTab>('signin')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [displayName, setDisplayName] = useState('')
  const [acceptedTerms, setAcceptedTerms] = useState(false)
  const [busy, setBusy] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  const [infoMsg, setInfoMsg] = useState<string | null>(null)

  if (isAuthenticated) {
    return <Navigate to="/dashboard" replace />
  }

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault()
    if (!supabase) return
    setErrorMsg(null)
    setInfoMsg(null)
    clearAuthError()

    if (tab === 'signup') {
      if (password.length < 12) {
        setErrorMsg('Please choose a password or passphrase of at least 12 characters.')
        return
      }
      if (!acceptedTerms) {
        setErrorMsg('Please accept the Terms and Privacy Notice before creating an account.')
        return
      }
    }

    setBusy(true)
    try {
      if (tab === 'signin') {
        const { error } = await supabase.auth.signInWithPassword({ email, password })
        if (error) {
          // Generic invalid-login message (§6.5)
          setErrorMsg('Invalid email or password. Please try again.')
        }
      } else if (tab === 'signup') {
        const { error } = await supabase.auth.signUp({
          email,
          password,
          options: { data: { display_name: displayName.trim() || undefined } },
        })
        if (error) {
          setErrorMsg('Could not complete sign-up. Please check your details and try again.')
        } else {
          setInfoMsg(
            'Check your email inbox to verify your address. Email verification is required before saving scan history.',
          )
        }
      } else {
        await supabase.auth.resetPasswordForEmail(email)
        // Generic response regardless of account existence (§4.2, §6.5)
        setInfoMsg(
          'If an account exists for that email address, a single-use password reset link has been sent.',
        )
      }
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="mx-auto max-w-md space-y-6">
      <div className="rounded-xl border border-slate-800 bg-[#0b1222] p-6">
        <div className="flex items-center gap-2.5">
          <Lock className="h-5 w-5 text-indigo-400" aria-hidden="true" />
          <h1 className="text-xl font-bold text-white">Account Access</h1>
        </div>
        <p className="mt-1 text-xs text-slate-400">
          Sign in to save redacted scan history, customize retention, and view your personal dashboard.
          Scanning works without an account.
        </p>

        {!isSupabaseConfigured ? (
          <div className="mt-4 rounded-lg border border-sky-700/50 bg-sky-950/40 p-4 text-xs text-sky-100">
            <div className="flex items-start gap-2">
              <Info className="mt-0.5 h-4 w-4 shrink-0 text-sky-300" aria-hidden="true" />
              <div>
                <div className="font-semibold">Supabase Auth not configured in this local environment</div>
                <p className="mt-1 text-sky-200/80">
                  Set <code>VITE_SUPABASE_URL</code> and <code>VITE_SUPABASE_ANON_KEY</code> in{' '}
                  <code>frontend/.env</code> (and <code>SUPABASE_URL</code> in backend <code>.env</code>) to
                  enable sign-in and history persistence. Guest scanning works without login.
                </p>
              </div>
            </div>
          </div>
        ) : (
          <>
            <div
              className="mt-5 flex gap-2"
              role="tablist"
              aria-label="Authentication mode"
              onKeyDown={(e) => {
                const order: AuthTab[] = ['signin', 'signup', 'reset']
                const idx = order.indexOf(tab)
                let nextIdx = idx
                if (e.key === 'ArrowRight') nextIdx = (idx + 1) % order.length
                else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + order.length) % order.length
                else if (e.key === 'Home') nextIdx = 0
                else if (e.key === 'End') nextIdx = order.length - 1
                else return
                e.preventDefault()
                const nextTab = order[nextIdx]
                setTab(nextTab)
                setErrorMsg(null)
                setInfoMsg(null)
                clearAuthError()
                document.getElementById(`auth-tab-${nextTab}`)?.focus()
              }}
            >
              {[
                { id: 'signin' as AuthTab, label: 'Sign in' },
                { id: 'signup' as AuthTab, label: 'Create account' },
                { id: 'reset' as AuthTab, label: 'Reset password' },
              ].map((t) => (
                <button
                  key={t.id}
                  id={`auth-tab-${t.id}`}
                  type="button"
                  role="tab"
                  aria-selected={tab === t.id}
                  aria-controls="auth-tabpanel"
                  tabIndex={tab === t.id ? 0 : -1}
                  onClick={() => {
                    setTab(t.id)
                    setErrorMsg(null)
                    setInfoMsg(null)
                    clearAuthError()
                  }}
                  className={`rounded-lg border px-3 py-1.5 text-xs font-medium ${
                    tab === t.id
                      ? 'border-indigo-500 bg-indigo-600/20 text-indigo-200'
                      : 'border-slate-700 bg-slate-900 text-slate-300'
                  }`}
                >
                  {t.label}
                </button>
              ))}
            </div>

            <div id="auth-tabpanel" role="tabpanel" aria-labelledby={`auth-tab-${tab}`}>
              <form onSubmit={handleSubmit} className="mt-4 space-y-3.5">
              {tab === 'signup' && (
                <div>
                  <label htmlFor="auth-name" className="block text-xs font-medium text-slate-300">
                    Display name (optional)
                  </label>
                  <input
                    id="auth-name"
                    type="text"
                    maxLength={100}
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                  />
                </div>
              )}

              <div>
                <label htmlFor="auth-email" className="block text-xs font-medium text-slate-300">
                  Email address
                </label>
                <input
                  id="auth-email"
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                />
              </div>

              {tab !== 'reset' && (
                <div>
                  <label htmlFor="auth-password" className="block text-xs font-medium text-slate-300">
                    Password {tab === 'signup' ? '(minimum 12 characters recommended)' : ''}
                  </label>
                  <input
                    id="auth-password"
                    type="password"
                    required
                    minLength={tab === 'signup' ? 12 : 1}
                    maxLength={128}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
                  />
                </div>
              )}

              {tab === 'signup' && (
                <label className="flex items-start gap-2 text-xs text-slate-300">
                  <input
                    type="checkbox"
                    checked={acceptedTerms}
                    onChange={(e) => setAcceptedTerms(e.target.checked)}
                    className="mt-0.5 rounded border-slate-600"
                  />
                  <span>
                    I accept the Terms &amp; Privacy Notice (only redacted previews and scan metadata are
                    stored; default retention 90 days).
                  </span>
                </label>
              )}

              {(errorMsg || authError) && (
                <div
                  role="alert"
                  className="flex items-start gap-2 rounded-lg border border-red-700/60 bg-red-950/50 p-3 text-xs text-red-100"
                >
                  <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" aria-hidden="true" />
                  <span>{errorMsg ?? authError}</span>
                </div>
              )}

              {infoMsg && (
                <div
                  role="status"
                  className="flex items-start gap-2 rounded-lg border border-sky-700/60 bg-sky-950/40 p-3 text-xs text-sky-100"
                >
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-sky-300" aria-hidden="true" />
                  <span>{infoMsg}</span>
                </div>
              )}

              <button
                type="submit"
                disabled={busy}
                className="w-full rounded-lg bg-indigo-600 py-2.5 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
              >
                {busy
                  ? 'Please wait...'
                  : tab === 'signin'
                    ? 'Sign in'
                    : tab === 'signup'
                      ? 'Create account'
                      : 'Send reset link'}
              </button>
            </form>
            </div>
          </>
        )}
      </div>
    </div>
  )
}
