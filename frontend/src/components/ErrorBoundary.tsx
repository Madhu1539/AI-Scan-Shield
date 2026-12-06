import { Component, type ErrorInfo, type ReactNode } from 'react'
import { AlertTriangle, RotateCcw } from 'lucide-react'

interface ErrorBoundaryProps {
  children: ReactNode
}

interface ErrorBoundaryState {
  hasError: boolean
}

export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  public state: ErrorBoundaryState = { hasError: false }

  public static getDerivedStateFromError(): ErrorBoundaryState {
    return { hasError: true }
  }

  public componentDidCatch(error: Error, info: ErrorInfo): void {
    console.error('Uncaught UI rendering error:', error.message, info.componentStack)
  }

  private handleReset = () => {
    this.setState({ hasError: false })
  }

  public render(): ReactNode {
    if (this.state.hasError) {
      return (
        <div
          role="alert"
          className="mx-auto my-12 max-w-lg rounded-2xl border border-red-800/60 bg-[#0b1222] p-6 text-slate-100 shadow-xl"
        >
          <div className="flex items-center gap-2.5 text-red-300">
            <AlertTriangle className="h-5 w-5" aria-hidden="true" />
            <h1 className="text-lg font-bold">Something went wrong displaying this view</h1>
          </div>
          <p className="mt-2 text-sm text-slate-300">
            An unexpected UI error occurred. No scan data was transmitted in this fallback screen.
          </p>
          <div className="mt-4 flex flex-wrap gap-3">
            <button
              type="button"
              onClick={this.handleReset}
              className="inline-flex items-center gap-1.5 rounded-lg bg-indigo-600 px-4 py-2 text-xs font-semibold text-white hover:bg-indigo-500"
            >
              <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Try again</span>
            </button>
            <a
              href="/"
              className="rounded-lg border border-slate-700 px-4 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
            >
              Return to Scam Analyzer
            </a>
          </div>
        </div>
      )
    }

    return this.props.children
  }
}
