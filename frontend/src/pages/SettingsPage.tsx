import { useState, type FormEvent } from 'react'
import { AlertTriangle, CheckCircle2, KeyRound, Settings, ShieldAlert } from 'lucide-react'
import { ApiClientError, api } from '../lib/api'
import { supabase } from '../lib/supabase'
import type { ProfileResponse } from '../types/api'

interface SettingsPageProps {
  token?: string | null
  profile: ProfileResponse
  onProfileUpdated: () => Promise<void>
  onAccountDeleted: () => Promise<void>
}

export function SettingsPage({
  token,
  profile,
  onProfileUpdated,
  onAccountDeleted,
}: SettingsPageProps) {
  const [displayName, setDisplayName] = useState(profile.display_name ?? '')
  const [language, setLanguage] = useState<'en' | 'hi' | 'hinglish'>(profile.language)
  const [retentionDays, setRetentionDays] = useState(profile.retention_days)
  const [saveConsent, setSaveConsent] = useState(profile.save_history_consent)
  const [saving, setSaving] = useState(false)
  const [msg, setMsg] = useState<string | null>(null)
  const [errMsg, setErrMsg] = useState<string | null>(null)
  const [confirmDeleteAccount, setConfirmDeleteAccount] = useState(false)
  const [newPassword, setNewPassword] = useState('')
  const [pwBusy, setPwBusy] = useState(false)
  const [pwMsg, setPwMsg] = useState<string | null>(null)
  const [pwErr, setPwErr] = useState<string | null>(null)

  const handleChangePassword = async (e: FormEvent) => {
    e.preventDefault()
    setPwMsg(null)
    setPwErr(null)
    if (newPassword.length < 12) {
      setPwErr('Password must be at least 12 characters.')
      return
    }
    if (!supabase) {
      setPwErr('Password changes require Supabase Auth to be configured.')
      return
    }
    setPwBusy(true)
    try {
      const { error } = await supabase.auth.updateUser({ password: newPassword })
      if (error) {
        setPwErr('Could not update password. Please sign in again recently and retry.')
      } else {
        setPwMsg('Password updated successfully.')
        setNewPassword('')
      }
    } finally {
      setPwBusy(false)
    }
  }

  const handleSave = async (e: FormEvent) => {
    e.preventDefault()
    setSaving(true)
    setMsg(null)
    setErrMsg(null)
    try {
      await api.patchProfile(token, {
        display_name: displayName.trim() || null,
        language,
        retention_days: retentionDays,
        save_history_consent: saveConsent,
      })
      await onProfileUpdated()
      setMsg('Privacy and profile settings updated.')
    } catch (err) {
      setErrMsg(err instanceof ApiClientError ? err.body.message : 'Failed to save settings.')
    } finally {
      setSaving(false)
    }
  }

  const handleDeleteAccount = async () => {
    setErrMsg(null)
    try {
      const res = await api.deleteAccount(token)
      if (res.status === 'deleted') {
        await onAccountDeleted()
      } else {
        setErrMsg('Account deletion partially completed. Please contact support.')
      }
    } catch (err) {
      setErrMsg(
        err instanceof ApiClientError
          ? err.body.message
          : 'Account deletion failed. Please sign in again recently and retry.',
      )
    }
  }

  return (
    <div className="mx-auto max-w-2xl space-y-6">
      <section className="rounded-xl border border-slate-800 bg-[#0b1222] p-6">
        <div className="flex items-center gap-2.5">
          <Settings className="h-5 w-5 text-indigo-400" aria-hidden="true" />
          <h1 className="text-2xl font-bold text-white">Profile &amp; Privacy Settings</h1>
        </div>

        <div className="mt-4 rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-xs text-slate-300">
          <div>Email: {profile.email ?? 'Unknown'}</div>
          <div className="mt-1">
            Verification status:{' '}
            <span className={profile.email_verified ? 'text-sky-300' : 'text-amber-300'}>
              {profile.email_verified ? 'Verified' : 'Unverified (history saving disabled)'}
            </span>
          </div>
        </div>

        <form onSubmit={handleSave} className="mt-5 space-y-4">
          <div>
            <label htmlFor="pref-name" className="block text-xs font-medium text-slate-300">
              Display name
            </label>
            <input
              id="pref-name"
              type="text"
              maxLength={100}
              value={displayName}
              onChange={(e) => setDisplayName(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
            />
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label htmlFor="pref-lang" className="block text-xs font-medium text-slate-300">
                Preferred language
              </label>
              <select
                id="pref-lang"
                value={language}
                onChange={(e) => setLanguage(e.target.value as 'en' | 'hi' | 'hinglish')}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              >
                <option value="en">English</option>
                <option value="hi">Hindi</option>
                <option value="hinglish">Hinglish</option>
              </select>
            </div>
            <div>
              <label htmlFor="pref-ret" className="block text-xs font-medium text-slate-300">
                Scan history retention (days, 1–365)
              </label>
              <input
                id="pref-ret"
                type="number"
                min={1}
                max={365}
                value={retentionDays}
                onChange={(e) => setRetentionDays(Number(e.target.value))}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
            </div>
          </div>

          <label className="flex items-start gap-2.5 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={saveConsent}
              onChange={(e) => setSaveConsent(e.target.checked)}
              className="mt-0.5"
            />
            <span>
              Save redacted previews and assessment metadata to my private Scan History (full raw text is
              never stored by default).
            </span>
          </label>

          {msg && (
            <div className="flex items-center gap-2 rounded-lg border border-sky-700/60 bg-sky-950/40 p-3 text-xs text-sky-100">
              <CheckCircle2 className="h-4 w-4 text-sky-300" aria-hidden="true" />
              <span>{msg}</span>
            </div>
          )}

          {errMsg && (
            <div role="alert" className="flex items-center gap-2 rounded-lg border border-red-700/60 bg-red-950/50 p-3 text-xs text-red-100">
              <AlertTriangle className="h-4 w-4 text-red-400" aria-hidden="true" />
              <span>{errMsg}</span>
            </div>
          )}

          <button
            type="submit"
            disabled={saving}
            className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
          >
            {saving ? 'Saving...' : 'Save settings'}
          </button>
        </form>
      </section>

      {/* Change Password (§5.7, §6.2) */}
      <section className="rounded-xl border border-slate-800 bg-[#0b1222] p-6">
        <div className="flex items-center gap-2 text-white">
          <KeyRound className="h-5 w-5 text-indigo-400" aria-hidden="true" />
          <h2 className="text-base font-semibold">Change Password</h2>
        </div>
        <p className="mt-1 text-xs text-slate-400">
          Minimum 12 characters recommended. Requires a recent authenticated session.
        </p>
        <form onSubmit={handleChangePassword} className="mt-4 space-y-3">
          <div>
            <label htmlFor="new-password" className="block text-xs font-medium text-slate-300">
              New password
            </label>
            <input
              id="new-password"
              type="password"
              minLength={12}
              maxLength={128}
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
            />
          </div>
          {pwMsg && <p className="text-xs text-sky-300">{pwMsg}</p>}
          {pwErr && <p className="text-xs text-red-300">{pwErr}</p>}
          <button
            type="submit"
            disabled={pwBusy}
            className="rounded-lg border border-indigo-500/40 bg-indigo-600/20 px-4 py-2 text-xs font-medium text-indigo-200 hover:bg-indigo-600/30 disabled:opacity-50"
          >
            {pwBusy ? 'Updating...' : 'Update password'}
          </button>
        </form>
      </section>

      {/* Account Deletion (§11, §6.4) */}
      <section className="rounded-xl border border-red-900/50 bg-[#0b1222] p-6">
        <div className="flex items-center gap-2 text-red-300">
          <ShieldAlert className="h-5 w-5" aria-hidden="true" />
          <h2 className="text-base font-semibold">Delete Account &amp; Data</h2>
        </div>
        <p className="mt-1 text-xs text-slate-400">
          Deletes your profile, saved scans, indicators, recommendations, and cached entries immediately.
          Requires a recent sign-in (within 15 minutes). Encrypted backups rotate per provider schedule and
          re-apply our deletion ledger on restore.
        </p>

        {!confirmDeleteAccount ? (
          <button
            type="button"
            onClick={() => setConfirmDeleteAccount(true)}
            className="mt-4 rounded-lg border border-red-700/60 bg-red-950/40 px-4 py-2 text-xs font-medium text-red-200 hover:bg-red-900/50"
          >
            Request account deletion
          </button>
        ) : (
          <div className="mt-4 flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={handleDeleteAccount}
              className="rounded-lg bg-red-600 px-4 py-2 text-xs font-semibold text-white hover:bg-red-500"
            >
              Permanently delete my account
            </button>
            <button
              type="button"
              onClick={() => setConfirmDeleteAccount(false)}
              className="rounded-lg border border-slate-700 px-3 py-2 text-xs text-slate-300"
            >
              Cancel
            </button>
          </div>
        )}
      </section>
    </div>
  )
}
