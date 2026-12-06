import { lazy, Suspense, type ReactNode } from 'react'
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom'
import { ErrorBoundary } from './components/ErrorBoundary'
import { Layout } from './components/Layout'
import { AuthProvider, useAuth } from './context/AuthContext'
import { AnalyzerPage } from './pages/AnalyzerPage'

const AuthPage = lazy(() =>
  import('./pages/AuthPage').then((m) => ({ default: m.AuthPage })),
)
const DashboardPage = lazy(() =>
  import('./pages/DashboardPage').then((m) => ({ default: m.DashboardPage })),
)
const HistoryPage = lazy(() =>
  import('./pages/HistoryPage').then((m) => ({ default: m.HistoryPage })),
)
const InsightsPage = lazy(() =>
  import('./pages/InsightsPage').then((m) => ({ default: m.InsightsPage })),
)
const PreventionPage = lazy(() =>
  import('./pages/PreventionPage').then((m) => ({ default: m.PreventionPage })),
)
const SettingsPage = lazy(() =>
  import('./pages/SettingsPage').then((m) => ({ default: m.SettingsPage })),
)

function PageFallback() {
  return (
    <div className="rounded-xl border border-slate-800 bg-[#0b1222] p-6 text-sm text-slate-400">
      Loading view...
    </div>
  )
}

function ProtectedRoute({ children }: { children: ReactNode }) {
  const { loading, isAuthenticated } = useAuth()
  if (loading) {
    // §4.2: No private-data flash before /api/auth/me resolves
    return (
      <div className="rounded-xl border border-slate-800 bg-[#0b1222] p-6 text-sm text-slate-400">
        Verifying session...
      </div>
    )
  }
  if (!isAuthenticated) {
    return <Navigate to="/auth" replace />
  }
  return <>{children}</>
}

function AppRoutes() {
  const { token, profile, isAuthenticated, signOut, refreshProfile } = useAuth()

  return (
    <Layout
      isAuthenticated={isAuthenticated}
      userEmail={profile?.email}
      onSignOut={signOut}
    >
      <ErrorBoundary>
        <Suspense fallback={<PageFallback />}>
          <Routes>
            <Route
              path="/"
              element={<AnalyzerPage token={token} isAuthenticated={isAuthenticated} />}
            />
            <Route path="/prevention" element={<PreventionPage />} />
            <Route path="/auth" element={<AuthPage />} />
            <Route
              path="/dashboard"
              element={
                <ProtectedRoute>
                  <DashboardPage token={token} displayName={profile?.display_name} />
                </ProtectedRoute>
              }
            />
            <Route
              path="/insights"
              element={
                <ProtectedRoute>
                  <InsightsPage token={token} />
                </ProtectedRoute>
              }
            />
            <Route
              path="/history"
              element={
                <ProtectedRoute>
                  <HistoryPage
                    token={token}
                    retentionDays={profile?.retention_days ?? 90}
                  />
                </ProtectedRoute>
              }
            />
            <Route
              path="/settings"
              element={
                <ProtectedRoute>
                  {profile && (
                    <SettingsPage
                      token={token}
                      profile={profile}
                      onProfileUpdated={refreshProfile}
                      onAccountDeleted={signOut}
                    />
                  )}
                </ProtectedRoute>
              }
            />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </Suspense>
      </ErrorBoundary>
    </Layout>
  )
}

export function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <AppRoutes />
      </AuthProvider>
    </BrowserRouter>
  )
}

export default App
