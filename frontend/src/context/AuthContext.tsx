import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from 'react'
import { ApiClientError, api } from '../lib/api'
import { isSupabaseConfigured, supabase } from '../lib/supabase'
import type { ProfileResponse } from '../types/api'

interface AuthContextValue {
  token: string | null
  profile: ProfileResponse | null
  loading: boolean
  isAuthenticated: boolean
  authError: string | null
  clearAuthError: () => void
  signOut: () => Promise<void>
  refreshProfile: () => Promise<void>
}

const AuthContext = createContext<AuthContextValue>({
  token: null,
  profile: null,
  loading: false,
  isAuthenticated: false,
  authError: null,
  clearAuthError: () => {},
  signOut: async () => {},
  refreshProfile: async () => {},
})

export function AuthProvider({ children }: { children: ReactNode }) {
  const [profile, setProfile] = useState<ProfileResponse | null>(null)
  const [loading, setLoading] = useState<boolean>(isSupabaseConfigured)
  const [authError, setAuthError] = useState<string | null>(null)

  const clearAuthError = useCallback(() => setAuthError(null), [])

  const syncWithBackend = useCallback(async (accessToken: string | null) => {
    try {
      const me = accessToken ? await api.exchangeSession(accessToken) : await api.getMe()
      setProfile(me)
      setAuthError(null)
    } catch (err) {
      if (err instanceof ApiClientError && err.status === 401) {
        setProfile(null)
        setAuthError(null)
      } else {
        setProfile(null)
        setAuthError('Could not establish a verified server session. Please try again.')
      }
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    if (!supabase) {
      setLoading(false)
      return
    }
    let mounted = true
    supabase.auth.getSession().then(({ data }) => {
      if (!mounted) return
      void syncWithBackend(data.session?.access_token ?? null)
    })

    const { data: sub } = supabase.auth.onAuthStateChange((event, session) => {
      if (!mounted) return
      if (event === 'SIGNED_OUT') {
        setProfile(null)
        setAuthError(null)
        return
      }
      if (session?.access_token) {
        void syncWithBackend(session.access_token)
      }
    })

    return () => {
      mounted = false
      sub.subscription.unsubscribe()
    }
  }, [syncWithBackend])

  const signOut = useCallback(async () => {
    await api.logoutSession().catch(() => undefined)
    if (supabase) {
      await supabase.auth.signOut()
    }
    setProfile(null)
    setAuthError(null)
  }, [])

  const refreshProfile = useCallback(async () => {
    await syncWithBackend(null)
  }, [syncWithBackend])

  return (
    <AuthContext.Provider
      value={{
        token: null,
        profile,
        loading,
        isAuthenticated: Boolean(profile),
        authError,
        clearAuthError,
        signOut,
        refreshProfile,
      }}
    >
      {children}
    </AuthContext.Provider>
  )
}

// eslint-disable-next-line react-refresh/only-export-components
export function useAuth() {
  return useContext(AuthContext)
}
