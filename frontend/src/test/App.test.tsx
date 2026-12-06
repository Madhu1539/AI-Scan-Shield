import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { MemoryRouter } from 'react-router-dom'
import { ErrorBoundary } from '../components/ErrorBoundary'
import { ResultPanel } from '../components/ResultPanel'
import { api } from '../lib/api'
import { HistoryPage } from '../pages/HistoryPage'
import { PreventionPage } from '../pages/PreventionPage'
import { SettingsPage } from '../pages/SettingsPage'
import type { AnalysisResult, ProfileResponse, ScanListResponse } from '../types/api'

vi.mock('../lib/supabase', () => ({
  isSupabaseConfigured: false,
  supabase: null,
}))

import App from '../App'

describe('AI Scam Shield Frontend E2E, Regression & Security Tests', () => {
  it('renders Scam Analyzer with all modes and demo samples', () => {
    render(<App />)
    expect(screen.getByRole('heading', { name: 'Scam Analyzer' })).toBeInTheDocument()
    expect(screen.getByRole('tab', { name: /Text \/ Message/i })).toBeInTheDocument()
    expect(screen.getByRole('tab', { name: /Email Text/i })).toBeInTheDocument()
    expect(screen.getByRole('tab', { name: /Website URL/i })).toBeInTheDocument()
    expect(screen.getByText(/Example: Hinglish KYC scam/i)).toBeInTheDocument()
  })

  it('preserves user input when analysis fails (timeout/network error recovery)', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockRejectedValueOnce(new Error('Network down'))
    render(<App />)

    const textarea = screen.getByLabelText(/Paste suspicious SMS/i)
    const msg = 'Your SBI account will be blocked today. Update KYC immediately.'
    fireEvent.change(textarea, { target: { value: msg } })
    fireEvent.click(screen.getByRole('button', { name: /Analyze Content/i }))

    await waitFor(() => {
      expect(screen.getByRole('alert')).toHaveTextContent(/Your input is preserved/i)
    })
    expect((screen.getByLabelText(/Paste suspicious SMS/i) as HTMLTextAreaElement).value).toBe(msg)
    fetchMock.mockRestore()
  })

  it('displays Low verdict_note directly and renders XSS payloads inert as text', () => {
    const xssPayload = '<img src=x onerror="alert(1)"><script>window.__xss=1</script><svg onload=alert(1)>'
    const lowResult: AnalysisResult = {
      scan_id: null,
      request_id: 'req_test_low',
      scan_type: 'text',
      status: 'completed',
      risk_score: 0,
      risk_level: 'low',
      primary_category: 'unknown',
      language: 'en',
      summary: `Summary with untrusted text: ${xssPayload}`,
      verdict_note:
        'No major indicators were found in this message. This does not verify the sender or that the message is genuine.',
      score_breakdown: {
        scoring_version: 's1.1',
        rule_score: 0,
        ai_score: 0,
        blend: { rules: 0.4, ai: 0.6 },
        floors_applied: [],
        caps_applied: [],
        disagreement: false,
        critical_gate_met: false,
        signal_groups_counted: [],
        qualifying_group_count: 0,
        provider_disagreement: false,
      },
      indicators: [
        {
          type: 'other_weak',
          group: 'other_weak',
          counted: false,
          severity: 'low',
          evidence_snippet: xssPayload,
          explanation: 'Rendered safely as text node.',
          source: 'ai',
        },
      ],
      recommendations: [],
      checks: [
        {
          check_name: 'text_rules',
          status: 'completed',
          core: true,
          result_summary: '0 signals found',
          provider: 'internal',
        },
      ],
      limitations: ['The sender cannot be verified from the message content.'],
      extracted_urls: ['https://example.com/login'],
      model_metadata: {
        prompt_version: 'p1.0',
        rules_version: 'r1.0',
        scoring_version: 's1.1',
        timestamp: '2026-12-06T10:00:00Z',
      },
    }

    const { container } = render(
      <MemoryRouter>
        <ResultPanel result={lowResult} onAnalyzeAnother={() => {}} onCheckLink={() => {}} />
      </MemoryRouter>,
    )

    expect(screen.getByTestId('low-verdict-note')).toHaveTextContent(
      'This does not verify the sender or that the message is genuine.',
    )
    expect(screen.getByText('Low risk indicators')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Check this link/i })).toBeInTheDocument()
    expect(screen.getByText('hxxps://example.com/login')).toBeInTheDocument()
    expect(container.querySelector('script')).toBeNull()
    expect(container.querySelector('img')).toBeNull()
    expect(container.querySelector('a[href="https://example.com/login"]')).toBeNull()

    fireEvent.click(screen.getByRole('tab', { name: /Paid \/ transferred/i }))
    expect(screen.getByText(/National Cyber Crime Helpline 1930/i)).toBeInTheDocument()
  })

  it('renders Retry, Add context, and provider review_url on partial/unable_to_assess results', () => {
    const partialResult: AnalysisResult = {
      scan_id: null,
      request_id: 'req_partial',
      scan_type: 'url',
      status: 'partial',
      reason: 'core_check_incomplete',
      risk_score: null,
      risk_level: 'unable_to_assess',
      primary_category: 'unknown',
      language: 'en',
      summary: "We couldn't assess this confidently. This does not mean it is safe.",
      verdict_note: null,
      score_breakdown: {
        scoring_version: 's1.1',
        rule_score: 0,
        ai_score: null,
        blend: null,
        floors_applied: [],
        caps_applied: [],
        disagreement: false,
        critical_gate_met: false,
        signal_groups_counted: [],
        qualifying_group_count: 0,
        provider_disagreement: false,
      },
      indicators: [],
      recommendations: [],
      checks: [
        {
          check_name: 'url_reputation',
          status: 'unavailable',
          core: true,
          result_summary: 'Reputation sources unavailable',
          provider: 'aggregated',
          error_code: 'provider_timeout',
          details: {
            provider_results: [
              {
                provider: 'google_safe_browsing',
                verdict_raw: 'listed_threat',
                match_level: 'exact_url',
                confidence: 'high',
                threat_type: 'SOCIAL_ENGINEERING',
                review_url: 'https://safebrowsing.google.com/safebrowsing/report_error/',
                checked_at: '2026-12-06T10:00:00Z',
              },
            ],
          },
        },
      ],
      limitations: ['Reputation sources were not checked.'],
      extracted_urls: ['https://example.com/'],
      model_metadata: {
        prompt_version: 'p1.0',
        rules_version: 'r1.0',
        scoring_version: 's1.1',
        timestamp: '2026-12-06T10:00:00Z',
      },
    }

    const onRetry = vi.fn()
    render(
      <MemoryRouter>
        <ResultPanel
          result={partialResult}
          onAnalyzeAnother={() => {}}
          onRetry={onRetry}
          onAddContext={() => {}}
        />
      </MemoryRouter>,
    )

    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(onRetry).toHaveBeenCalledTimes(1)
    expect(screen.getByRole('button', { name: /Add context/i })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /Report false positive \/ review/i })).toHaveAttribute(
      'rel',
      'noopener noreferrer',
    )
  })

  it('renders HistoryPage pagination and SettingsPage change-password form', async () => {
    const fakeList: ScanListResponse = {
      items: Array.from({ length: 20 }, (_, i) => ({
        scan_id: `scan-${i}`,
        scan_type: 'text',
        safe_preview: `Preview ${i}`,
        risk_score: 50,
        risk_level: 'high',
        primary_category: 'phishing',
        status: 'completed',
        created_at: '2026-12-06T10:00:00Z',
      })),
      total: 45,
      page: 1,
      page_size: 20,
    }
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(JSON.stringify(fakeList), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    )

    render(
      <MemoryRouter>
        <HistoryPage token="tok" retentionDays={90} />
      </MemoryRouter>,
    )
    await waitFor(() => {
      expect(screen.getByText('Preview 0')).toBeInTheDocument()
    })
    expect(screen.getByRole('button', { name: 'Next' })).toBeInTheDocument()
    fetchMock.mockRestore()

    const profile: ProfileResponse = {
      id: 'user-1',
      email: 'user@example.com',
      display_name: 'Tester',
      language: 'en',
      retention_days: 90,
      save_history_consent: true,
      email_verified: true,
      created_at: '2026-12-06T10:00:00Z',
    }
    render(
      <MemoryRouter>
        <SettingsPage
          token="tok"
          profile={profile}
          onProfileUpdated={async () => {}}
          onAccountDeleted={async () => {}}
        />
      </MemoryRouter>,
    )
    expect(screen.getByRole('heading', { name: /Change Password/i })).toBeInTheDocument()
  })

  it('renders Prevention checklists and India reporting resources with verification dates', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(JSON.stringify([]), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    )
    render(
      <MemoryRouter>
        <PreventionPage />
      </MemoryRouter>,
    )

    expect(screen.getByText(/Before You Click a Link/i)).toBeInTheDocument()
    expect(screen.getByText(/National Cyber Crime Helpline — 1930/i)).toBeInTheDocument()
    await waitFor(() => {
      expect(screen.getAllByText(/Last verified on 2026-12-06/i).length).toBeGreaterThanOrEqual(1)
    })
    fetchMock.mockRestore()
  })

  it('renders ErrorBoundary fallback UI when a descendant throws (CQ-03)', () => {
    const consoleSpy = vi.spyOn(console, 'error').mockImplementation(() => {})
    function Boom(): never {
      throw new Error('render failure')
    }
    render(
      <ErrorBoundary>
        <Boom />
      </ErrorBoundary>,
    )
    expect(screen.getByRole('alert')).toHaveTextContent(/Something went wrong displaying this view/i)
    expect(screen.getByRole('button', { name: /Try again/i })).toBeInTheDocument()
    consoleSpy.mockRestore()
  })

  it('uses accessible inline confirmation instead of window.confirm on HistoryPage delete (CQ-05)', async () => {
    const confirmSpy = vi.spyOn(window, 'confirm')
    const fakeList: ScanListResponse = {
      items: [
        {
          scan_id: 'scan-delete-1',
          scan_type: 'text',
          safe_preview: 'Suspicious KYC link',
          risk_score: 70,
          risk_level: 'high',
          primary_category: 'phishing',
          status: 'completed',
          created_at: '2026-12-06T10:00:00Z',
        },
      ],
      total: 1,
      page: 1,
      page_size: 20,
    }
    const fetchMock = vi
      .spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(
        new Response(JSON.stringify(fakeList), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ status: 'deleted' }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ ...fakeList, items: [], total: 0 }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      )

    render(
      <MemoryRouter>
        <HistoryPage retentionDays={90} />
      </MemoryRouter>,
    )
    await waitFor(() => {
      expect(screen.getByText('Suspicious KYC link')).toBeInTheDocument()
    })
    fireEvent.click(screen.getByRole('button', { name: 'Delete scan scan-delete-1' }))
    expect(confirmSpy).not.toHaveBeenCalled()
    expect(screen.getByRole('button', { name: 'Confirm' })).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Confirm' }))
    await waitFor(() => {
      expect(screen.getByText(/No scans match your history filters yet/i)).toBeInTheDocument()
    })
    confirmSpy.mockRestore()
    fetchMock.mockRestore()
  })

  it('sends credentials include and X-CSRF-Token on mutating requests (SEC-005)', async () => {
    document.cookie = 'scam_shield_csrf=test-csrf-value-123; path=/'
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          id: 'u-1',
          email: 'u@example.com',
          display_name: 'User',
          language: 'en',
          retention_days: 90,
          save_history_consent: true,
          email_verified: true,
          created_at: '2026-12-06T10:00:00Z',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      ),
    )

    await api.patchProfile(null, { save_history_consent: true })
    expect(fetchMock).toHaveBeenCalledTimes(1)
    const [, init] = fetchMock.mock.calls[0]
    expect(init?.credentials).toBe('include')
    expect((init?.headers as Record<string, string>)['X-CSRF-Token']).toBe('test-csrf-value-123')
    expect((init?.headers as Record<string, string>).Authorization).toBeUndefined()
    fetchMock.mockRestore()
  })

  it('provides skip link, ARIA tabpanel wiring, and keyboard arrow navigation', () => {
    render(<App />)
    const skip = screen.getByRole('link', { name: /Skip to main content/i })
    expect(skip).toHaveAttribute('href', '#main-content')
    expect(document.getElementById('main-content')).not.toBeNull()

    const textTab = screen.getByRole('tab', { name: /Text \/ Message/i })
    const emailTab = screen.getByRole('tab', { name: /Email Text/i })
    expect(textTab).toHaveAttribute('aria-controls', 'analyzer-tabpanel')
    expect(screen.getByRole('tabpanel')).toBeInTheDocument()

    fireEvent.keyDown(textTab.parentElement!, { key: 'ArrowRight' })
    expect(emailTab).toHaveAttribute('aria-selected', 'true')
  })
})
