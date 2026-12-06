export type ScanType = 'text' | 'email' | 'url' | 'image'
export type OverallStatus = 'completed' | 'partial' | 'unable_to_assess'
export type RiskLevel = 'low' | 'medium' | 'high' | 'critical' | 'unable_to_assess'
export type CheckStatus = 'completed' | 'unavailable' | 'failed' | 'not_applicable'

export type ScamCategory =
  | 'phishing'
  | 'impersonation'
  | 'fake_job'
  | 'fake_offer'
  | 'shopping_fraud'
  | 'upi_payment_fraud'
  | 'kyc_account_block'
  | 'digital_arrest_extortion'
  | 'loan_app_harassment'
  | 'courier_customs'
  | 'malware_link'
  | 'social_engineering'
  | 'other'
  | 'unknown'

export type CorrelationGroup =
  | 'secret_request'
  | 'money_demand'
  | 'coercion_pressure'
  | 'lure'
  | 'impersonation'
  | 'malicious_install'
  | 'url_brand_impersonation'
  | 'url_obfuscation'
  | 'provider_reputation'
  | 'channel_shift'
  | 'url_shortener'
  | 'url_tld'
  | 'domain_age'
  | 'other_weak'

export interface ErrorDetail {
  field: string
  issue: string
}

export interface ErrorBody {
  code: string
  message: string
  request_id: string
  details?: ErrorDetail[] | null
  retry_after_seconds?: number | null
}

export interface ErrorEnvelope {
  error: ErrorBody
}

export interface ScoreBlend {
  rules: number
  ai: number
}

export interface ScoreBreakdown {
  scoring_version: string
  rule_score: number | null
  ai_score: number | null
  blend: ScoreBlend | null
  floors_applied: string[]
  caps_applied: string[]
  disagreement: boolean
  critical_gate_met: boolean
  signal_groups_counted: CorrelationGroup[]
  qualifying_group_count: number
  provider_disagreement: boolean
}

export interface Indicator {
  type: string
  group: CorrelationGroup
  counted: boolean
  severity: 'low' | 'medium' | 'high' | 'critical'
  evidence_snippet: string
  explanation: string
  source: 'rule' | 'ai' | 'provider' | 'lexical'
}

export interface Recommendation {
  priority: number
  action: string
  reason: string
  incident_stage: 'prevent' | 'respond'
}

export interface ProviderResult {
  provider: string
  verdict_raw: 'listed_threat' | 'heuristic_flag' | 'no_match'
  match_level: 'exact_url' | 'host' | 'domain' | 'none'
  confidence: 'high' | 'low'
  threat_type?: string | null
  review_url?: string | null
  checked_at: string
}

export interface CheckDetails {
  provider_results?: ProviderResult[] | null
  extracted_urls?: string[] | null
  domain_age_days?: number | null
  registrar?: string | null
}

export interface CheckResult {
  check_name: 'text_rules' | 'ai_assessment' | 'url_lexical' | 'url_reputation' | 'domain_age'
  status: CheckStatus
  core: boolean
  result_summary: string
  provider?: string | null
  error_code?: string | null
  checked_at?: string | null
  details?: CheckDetails | null
}

export interface ModelMetadata {
  provider?: string | null
  model?: string | null
  prompt_version: string
  rules_version: string
  scoring_version: string
  timestamp: string
}

export interface AnalysisResult {
  scan_id: string | null
  request_id: string
  scan_type: ScanType
  status: OverallStatus
  reason?: 'insufficient_content' | 'core_check_incomplete' | 'ai_inconclusive' | null
  risk_score: number | null
  risk_level: RiskLevel
  primary_category: ScamCategory
  language: string
  summary: string
  verdict_note: string | null
  score_breakdown: ScoreBreakdown
  indicators: Indicator[]
  recommendations: Recommendation[]
  checks: CheckResult[]
  limitations: string[]
  extracted_urls: string[]
  model_metadata: ModelMetadata
}

export type AnalyzeContext =
  | 'sms'
  | 'whatsapp'
  | 'email'
  | 'social'
  | 'job'
  | 'shopping'
  | 'payment'
  | 'other'

export interface TextAnalyzeRequest {
  content: string
  scan_type: 'text' | 'email'
  context?: AnalyzeContext | null
  language?: 'auto' | 'en' | 'hi' | 'hinglish'
}

export interface UrlAnalyzeRequest {
  url: string
  context?: AnalyzeContext | null
  language?: 'auto' | 'en' | 'hi' | 'hinglish'
}

export interface ProfileResponse {
  id: string
  email?: string | null
  display_name?: string | null
  language: 'en' | 'hi' | 'hinglish'
  retention_days: number
  save_history_consent: boolean
  email_verified: boolean
  created_at: string
}

export interface ScanSummaryItem {
  scan_id: string
  scan_type: ScanType
  safe_preview: string
  risk_score: number | null
  risk_level: RiskLevel
  primary_category: ScamCategory
  status: OverallStatus
  created_at: string
}

export interface ScanListResponse {
  items: ScanSummaryItem[]
  total: number
  page: number
  page_size: number
}

export interface ScanDetailResponse {
  scan_id: string
  safe_preview: string
  created_at: string
  result: AnalysisResult
}

export interface CategoryTrendItem {
  category: ScamCategory
  count: number
}

export interface DashboardSummaryResponse {
  total_scans: number
  high_critical_count: number
  low_risk_count: number
  unable_to_assess_count: number
  recent_scans: ScanSummaryItem[]
  category_breakdown: CategoryTrendItem[]
  is_demo_data: boolean
}

export interface AwarenessArticle {
  id: string
  slug: string
  title: string
  topic: string
  language: string
  summary: string
  body: string
  source_url?: string | null
  source_date?: string | null
  updated_at: string
}
