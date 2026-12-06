import { useState } from 'react'
import { LifeBuoy, PhoneCall } from 'lucide-react'

type ActedScenario =
  | 'received_only'
  | 'clicked_only'
  | 'entered_password'
  | 'shared_otp_card'
  | 'paid_money'
  | 'installed_apk_remote'
  | 'digital_arrest_call'

const SCENARIOS: { id: ActedScenario; label: string; steps: string[] }[] = [
  {
    id: 'received_only',
    label: 'Received only',
    steps: [
      'Do not click links, reply, or share the message.',
      'Verify via an official app, website, or phone number you look up yourself.',
      'Block and report the sender as spam/phishing.',
    ],
  },
  {
    id: 'clicked_only',
    label: 'Clicked link, entered nothing',
    steps: [
      'Close the page immediately.',
      'Do not install any suggested apps or grant browser permissions.',
      'Check your browser downloads folder for any unexpected files.',
    ],
  },
  {
    id: 'entered_password',
    label: 'Entered password',
    steps: [
      'Change your password immediately from the official website or app (never via the link).',
      'Sign out of all other active sessions.',
      'Enable multi-factor authentication (MFA) and change the password on any other account where you reused it.',
    ],
  },
  {
    id: 'shared_otp_card',
    label: 'Shared OTP / PIN / card / bank data',
    steps: [
      'Call your bank or card issuer immediately using the official number on the back of your card or official app.',
      'Request an immediate card block, UPI freeze, or netbanking lock as advised.',
      'Monitor your recent transactions closely for unauthorized activity.',
    ],
  },
  {
    id: 'paid_money',
    label: 'Paid / transferred (UPI / bank / card)',
    steps: [
      'Contact your bank and UPI app fraud helpline immediately.',
      'Call the National Cyber Crime Helpline 1930 right away and report at cybercrime.gov.in — early reporting improves the chance of holding funds.',
      'Save screenshots, UPI transaction IDs (UTR), and sender numbers/handles.',
    ],
  },
  {
    id: 'installed_apk_remote',
    label: 'Downloaded APK or remote-access app',
    steps: [
      'Disconnect the device from Wi-Fi and mobile data immediately.',
      'Uninstall the unknown APK or remote-access app (AnyDesk / TeamViewer / QuickSupport) and revoke Device Admin / Accessibility permissions.',
      'Change banking and email passwords from a separate, clean device, and seek qualified help if unsure.',
    ],
  },
  {
    id: 'digital_arrest_call',
    label: 'Digital-arrest / threat call',
    steps: [
      'Hang up immediately. No Indian police, CBI, ED, customs, or court arrests people or collects money over video call.',
      'Inform a trusted family member or friend so you are not isolated.',
      'Report the caller number at 1930 and Sanchar Saathi Chakshu (sancharsaathi.gov.in).',
    ],
  },
]

export function IncidentGuidance() {
  const [selected, setSelected] = useState<ActedScenario>('received_only')
  const active = SCENARIOS.find((s) => s.id === selected) ?? SCENARIOS[0]

  return (
    <section
      aria-labelledby="already-acted-heading"
      className="rounded-xl border border-slate-800 bg-[#0b1222] p-5"
    >
      <div className="flex items-center gap-2">
        <LifeBuoy className="h-5 w-5 text-indigo-400" aria-hidden="true" />
        <h3 id="already-acted-heading" className="text-base font-semibold text-white">
          Already acted? Choose what happened
        </h3>
      </div>
      <p className="mt-1 text-xs text-slate-400">
        Take calm, practical steps right away. Scams use high-pressure deception—acting quickly helps limit impact.
      </p>

      <div
        className="mt-3 flex flex-wrap gap-2"
        role="tablist"
        aria-label="Incident stage"
        onKeyDown={(e) => {
          const idx = SCENARIOS.findIndex((s) => s.id === selected)
          let nextIdx = idx
          if (e.key === 'ArrowRight') nextIdx = (idx + 1) % SCENARIOS.length
          else if (e.key === 'ArrowLeft') nextIdx = (idx - 1 + SCENARIOS.length) % SCENARIOS.length
          else if (e.key === 'Home') nextIdx = 0
          else if (e.key === 'End') nextIdx = SCENARIOS.length - 1
          else return
          e.preventDefault()
          const next = SCENARIOS[nextIdx]
          setSelected(next.id)
          document.getElementById(`incident-tab-${next.id}`)?.focus()
        }}
      >
        {SCENARIOS.map((s) => (
          <button
            key={s.id}
            id={`incident-tab-${s.id}`}
            type="button"
            role="tab"
            aria-selected={selected === s.id}
            aria-controls="incident-tabpanel"
            tabIndex={selected === s.id ? 0 : -1}
            onClick={() => setSelected(s.id)}
            className={`rounded-lg border px-3 py-1.5 text-xs font-medium transition-colors ${
              selected === s.id
                ? 'border-indigo-500 bg-indigo-600/25 text-indigo-200'
                : 'border-slate-700 bg-slate-900/60 text-slate-300 hover:border-slate-600 hover:text-white'
            }`}
          >
            {s.label}
          </button>
        ))}
      </div>

      <div
        id="incident-tabpanel"
        role="tabpanel"
        aria-labelledby={`incident-tab-${selected}`}
        className="mt-4 rounded-lg border border-slate-800 bg-slate-950/60 p-4"
      >
        <ol className="list-decimal space-y-2 pl-5 text-sm text-slate-200">
          {active.steps.map((step, idx) => (
            <li key={idx}>{step}</li>
          ))}
        </ol>
        <div className="mt-3 flex flex-wrap items-center gap-4 border-t border-slate-800 pt-3 text-xs text-slate-400">
          <span className="inline-flex items-center gap-1.5 font-medium text-amber-300">
            <PhoneCall className="h-3.5 w-3.5" aria-hidden="true" />
            India Cyber Helpline: 1930
          </span>
          <span>Portal: cybercrime.gov.in</span>
          <span>Chakshu: sancharsaathi.gov.in</span>
        </div>
      </div>
    </section>
  )
}
