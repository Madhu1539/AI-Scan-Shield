import type {
  AnalysisResult,
  AwarenessArticle,
  DashboardSummaryResponse,
  ErrorBody,
  ErrorEnvelope,
  ProfileResponse,
  ScanDetailResponse,
  ScanListResponse,
  TextAnalyzeRequest,
  UrlAnalyzeRequest,
} from '../types/api'

const API_BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined) ?? ''
const MUTATING_METHODS = new Set(['POST', 'PATCH', 'PUT', 'DELETE'])

export class ApiClientError extends Error {
  public readonly status: number
  public readonly body: ErrorBody

  constructor(status: number, body: ErrorBody) {
    super(body.message)
    this.status = status
    this.body = body
  }
}

export function getCsrfToken(): string | null {
  if (typeof document === 'undefined' || !document.cookie) return null
  for (const part of document.cookie.split(';')) {
    const [rawName, ...rest] = part.trim().split('=')
    if (rawName === 'scam_shield_csrf') {
      const value = rest.join('=')
      return value ? decodeURIComponent(value) : null
    }
  }
  return null
}

async function requestJson<T>(
  path: string,
  options: RequestInit & { token?: string | null; signal?: AbortSignal } = {},
): Promise<T> {
  const { token, headers: customHeaders, ...rest } = options
  const method = (rest.method ?? 'GET').toUpperCase()
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(customHeaders as Record<string, string> | undefined),
  }
  if (token) {
    headers.Authorization = `Bearer ${token}`
  }
  if (MUTATING_METHODS.has(method) && !headers['X-CSRF-Token']) {
    const csrfToken = getCsrfToken()
    if (csrfToken) {
      headers['X-CSRF-Token'] = csrfToken
    }
  }

  const response = await fetch(`${API_BASE}${path}`, {
    ...rest,
    credentials: 'include',
    headers,
  })

  if (!response.ok) {
    let parsed: ErrorEnvelope | null = null
    try {
      parsed = (await response.json()) as ErrorEnvelope
    } catch {
      parsed = null
    }
    if (parsed?.error) {
      throw new ApiClientError(response.status, parsed.error)
    }
    throw new ApiClientError(response.status, {
      code: 'internal_error',
      message: 'Request failed. Please try again.',
      request_id: response.headers.get('X-Request-ID') ?? 'req_unknown',
    })
  }

  return (await response.json()) as T
}

export const api = {
  analyzeText: (payload: TextAnalyzeRequest, token?: string | null) =>
    requestJson<AnalysisResult>('/api/analyze/text', {
      method: 'POST',
      body: JSON.stringify(payload),
      token,
    }),

  analyzeUrl: (payload: UrlAnalyzeRequest, token?: string | null) =>
    requestJson<AnalysisResult>('/api/analyze/url', {
      method: 'POST',
      body: JSON.stringify(payload),
      token,
    }),

  exchangeSession: (accessToken: string) =>
    requestJson<ProfileResponse>('/api/auth/session', {
      method: 'POST',
      body: JSON.stringify({ access_token: accessToken }),
    }),

  logoutSession: () =>
    requestJson<{ status: string }>('/api/auth/logout', {
      method: 'POST',
    }),

  getMe: (token?: string | null) =>
    requestJson<ProfileResponse>('/api/auth/me', { method: 'GET', token }),

  patchProfile: (
    token: string | null | undefined,
    payload: Partial<Pick<ProfileResponse, 'display_name' | 'language' | 'retention_days' | 'save_history_consent'>>,
  ) =>
    requestJson<ProfileResponse>('/api/profile', {
      method: 'PATCH',
      body: JSON.stringify(payload),
      token,
    }),

  getDashboardSummary: (token?: string | null, signal?: AbortSignal) =>
    requestJson<DashboardSummaryResponse>('/api/dashboard/summary', {
      method: 'GET',
      token,
      signal,
    }),

  getScans: (token: string | null | undefined, params: URLSearchParams, signal?: AbortSignal) =>
    requestJson<ScanListResponse>(`/api/scans?${params.toString()}`, {
      method: 'GET',
      token,
      signal,
    }),

  getScanDetail: (token: string | null | undefined, scanId: string, signal?: AbortSignal) =>
    requestJson<ScanDetailResponse>(`/api/scans/${encodeURIComponent(scanId)}`, {
      method: 'GET',
      token,
      signal,
    }),

  deleteScan: (token: string | null | undefined, scanId: string) =>
    requestJson<{ status: string }>(`/api/scans/${encodeURIComponent(scanId)}`, {
      method: 'DELETE',
      token,
    }),

  clearScans: (token?: string | null) =>
    requestJson<{ status: string; deleted_count?: number }>('/api/scans', {
      method: 'DELETE',
      body: JSON.stringify({ confirm: true }),
      token,
    }),

  submitFeedback: (
    token: string | null | undefined,
    scanId: string,
    payload: { rating: string; comment?: string; consent: boolean },
  ) =>
    requestJson<{ id: string; scan_id: string; status: string }>(
      `/api/scans/${encodeURIComponent(scanId)}/feedback`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
        token,
      },
    ),

  deleteAccount: (token?: string | null) =>
    requestJson<{ status: string; details: Record<string, string> }>('/api/account', {
      method: 'DELETE',
      body: JSON.stringify({ confirm: true }),
      token,
    }),

  getAwareness: () => requestJson<AwarenessArticle[]>('/api/awareness', { method: 'GET' }),
}
