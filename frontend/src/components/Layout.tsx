import { useEffect, useRef, useState, type ReactNode } from 'react'
import { Link, useLocation } from 'react-router-dom'
import {
  BookOpen,
  History,
  LayoutDashboard,
  LogIn,
  LogOut,
  Menu,
  Search,
  Settings,
  Shield,
  TrendingUp,
  X,
} from 'lucide-react'

interface LayoutProps {
  children: ReactNode
  isAuthenticated?: boolean
  userEmail?: string | null
  onSignOut?: () => void
}

export function Layout({
  children,
  isAuthenticated = false,
  userEmail,
  onSignOut,
}: LayoutProps) {
  const [mobileOpen, setMobileOpen] = useState(false)
  const location = useLocation()
  const menuBtnRef = useRef<HTMLButtonElement | null>(null)
  const closeBtnRef = useRef<HTMLButtonElement | null>(null)

  useEffect(() => {
    if (!mobileOpen) return
    closeBtnRef.current?.focus()
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setMobileOpen(false)
        menuBtnRef.current?.focus()
      }
    }
    window.addEventListener('keydown', handleKeyDown)
    return () => window.removeEventListener('keydown', handleKeyDown)
  }, [mobileOpen])

  // §5.1: Guests see Analyzer, Prevention, and Sign in. Authenticated users see full sidebar.
  const navItems = isAuthenticated
    ? [
        { to: '/dashboard', label: 'Dashboard', icon: LayoutDashboard },
        { to: '/', label: 'Scam Analyzer', icon: Search },
        { to: '/prevention', label: 'Scam Prevention', icon: BookOpen },
        { to: '/insights', label: 'Threat Insights', icon: TrendingUp },
        { to: '/history', label: 'Scan History', icon: History },
        { to: '/settings', label: 'Settings', icon: Settings },
      ]
    : [
        { to: '/', label: 'Scam Analyzer', icon: Search },
        { to: '/prevention', label: 'Scam Prevention', icon: BookOpen },
        { to: '/auth', label: 'Sign in', icon: LogIn },
      ]

  const renderLinks = (onNavigate?: () => void) => (
    <nav aria-label="Main navigation" className="space-y-1 px-3 py-4">
      {navItems.map(({ to, label, icon: Icon }) => {
        const active = location.pathname === to
        return (
          <Link
            key={to}
            to={to}
            onClick={onNavigate}
            className={`flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors ${
              active
                ? 'bg-indigo-600/20 text-indigo-300 border border-indigo-500/30'
                : 'text-slate-300 hover:bg-slate-800/70 hover:text-white'
            }`}
          >
            <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{label}</span>
          </Link>
        )
      })}
    </nav>
  )

  return (
    <div className="min-h-screen bg-[#060b16] text-slate-100 flex flex-col md:flex-row">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50 focus:rounded-lg focus:bg-indigo-600 focus:px-4 focus:py-2 focus:text-xs focus:font-semibold focus:text-white"
      >
        Skip to main content
      </a>
      {/* Desktop Sidebar */}
      <aside className="hidden md:flex md:w-64 md:flex-col md:border-r md:border-slate-800/80 md:bg-[#0b1222]">
        <div className="flex items-center gap-3 border-b border-slate-800/80 px-5 py-4">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-indigo-600/20 border border-indigo-500/40 text-indigo-400">
            <Shield className="h-5 w-5" aria-hidden="true" />
          </div>
          <div>
            <div className="text-sm font-bold tracking-tight text-white">AI Scam Shield</div>
            <div className="text-xs text-slate-400">Check before you trust.</div>
          </div>
        </div>
        <div className="flex-1 overflow-y-auto">{renderLinks()}</div>
        {isAuthenticated && (
          <div className="border-t border-slate-800/80 p-4 text-xs text-slate-400">
            <div className="truncate font-medium text-slate-200">{userEmail ?? 'Signed in'}</div>
            {onSignOut && (
              <button
                type="button"
                onClick={onSignOut}
                className="mt-2 inline-flex items-center gap-1.5 text-slate-300 hover:text-white"
              >
                <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Sign out</span>
              </button>
            )}
          </div>
        )}
      </aside>

      {/* Mobile Top Bar & Drawer */}
      <div className="flex flex-1 flex-col min-w-0">
        <header className="flex items-center justify-between border-b border-slate-800/80 bg-[#0b1222] px-4 py-3 md:px-6">
          <div className="flex items-center gap-3 md:hidden">
            <button
              ref={menuBtnRef}
              type="button"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation menu"
              aria-expanded={mobileOpen}
              aria-controls="mobile-nav-drawer"
              className="rounded-lg p-2 text-slate-300 hover:bg-slate-800 hover:text-white"
            >
              <Menu className="h-5 w-5" />
            </button>
            <Link to="/" className="flex items-center gap-2">
              <Shield className="h-5 w-5 text-indigo-400" aria-hidden="true" />
              <span className="font-bold text-white">AI Scam Shield</span>
            </Link>
          </div>
          <div className="hidden md:block text-xs text-slate-400">
            Detect, explain &amp; prevent digital scams — risk assessment, not a guarantee
          </div>
          <div className="flex items-center gap-3">
            {!isAuthenticated ? (
              <Link
                to="/auth"
                className="rounded-lg border border-indigo-500/40 bg-indigo-600/20 px-3 py-1.5 text-xs font-medium text-indigo-200 hover:bg-indigo-600/30"
              >
                Sign in to save history
              </Link>
            ) : (
              <span className="text-xs text-slate-300 hidden sm:inline">
                {userEmail ?? 'Authenticated'}
              </span>
            )}
          </div>
        </header>

        {mobileOpen && (
          <div
            id="mobile-nav-drawer"
            className="fixed inset-0 z-50 flex md:hidden"
            role="dialog"
            aria-modal="true"
            aria-label="Mobile navigation"
          >
            <div
              className="fixed inset-0 bg-black/70"
              onClick={() => {
                setMobileOpen(false)
                menuBtnRef.current?.focus()
              }}
              aria-hidden="true"
            />
            <div className="relative flex w-72 max-w-full flex-col bg-[#0b1222] border-r border-slate-800">
              <div className="flex items-center justify-between border-b border-slate-800 px-4 py-4">
                <div className="flex items-center gap-2">
                  <Shield className="h-5 w-5 text-indigo-400" aria-hidden="true" />
                  <span className="font-bold text-white">AI Scam Shield</span>
                </div>
                <button
                  ref={closeBtnRef}
                  type="button"
                  onClick={() => {
                    setMobileOpen(false)
                    menuBtnRef.current?.focus()
                  }}
                  aria-label="Close navigation menu"
                  className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
                >
                  <X className="h-5 w-5" />
                </button>
              </div>
              <div className="flex-1 overflow-y-auto">
                {renderLinks(() => setMobileOpen(false))}
              </div>
            </div>
          </div>
        )}

        <main id="main-content" tabIndex={-1} className="flex-1 p-4 md:p-8 max-w-6xl w-full mx-auto">
          {children}
        </main>
      </div>
    </div>
  )
}
