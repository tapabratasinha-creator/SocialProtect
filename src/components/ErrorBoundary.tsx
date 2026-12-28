import React, { Component, ErrorInfo, ReactNode } from 'react';
import { AlertCircle, RefreshCw } from 'lucide-react';
import { Button } from './ui/Button';

interface Props {
  children: ReactNode;
}

interface State {
  hasError: boolean;
  error: Error | null;
}

export class ErrorBoundary extends Component<Props, State> {
  public state: State = {
    hasError: false,
    error: null,
  };

  public static getDerivedStateFromError(error: Error): State {
    return { hasError: true, error };
  }

  public componentDidCatch(error: Error, errorInfo: ErrorInfo) {
    console.error('SocialProtect ErrorBoundary caught an error:', error, errorInfo);
  }

  public render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen bg-[var(--sp-bg-app)] flex items-center justify-center p-6 text-[var(--sp-text-primary)]">
          <div className="max-w-md w-full bg-[var(--sp-bg-surface)] rounded-[12px] border border-[var(--sp-border)] p-6 text-center space-y-4">
            <div className="w-10 h-10 rounded-[10px] bg-[var(--sp-high-bg)] border border-[var(--sp-high-border)] text-[var(--sp-high)] mx-auto flex items-center justify-center">
              <AlertCircle className="w-5 h-5" aria-hidden="true" />
            </div>
            <div>
              <h2 className="text-[18px] font-semibold text-[var(--sp-text-primary)]">
                Unable to display this screen
              </h2>
              <p className="text-[13px] text-[var(--sp-text-secondary)] mt-1 leading-relaxed">
                {this.state.error?.message || 'An unexpected interface error occurred.'}
              </p>
            </div>
            <Button
              variant="primary"
              size="sm"
              onClick={() => window.location.reload()}
              icon={<RefreshCw className="w-4 h-4" />}
            >
              Reload SocialProtect
            </Button>
          </div>
        </div>
      );
    }

    return this.props.children;
  }
}
