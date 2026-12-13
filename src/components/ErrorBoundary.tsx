import React from 'react';
import { AlertTriangle, RefreshCw } from 'lucide-react';

interface State {
  hasError: boolean;
  message: string;
}

export class ErrorBoundary extends React.Component<{ children: React.ReactNode }, State> {
  state: State = { hasError: false, message: '' };

  static getDerivedStateFromError(error: Error): State {
    return { hasError: true, message: error?.message || 'Unexpected interface error occurred.' };
  }

  componentDidCatch(error: Error) {
    console.error('XIPHOS ErrorBoundary:', error);
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen bg-[#FAF8F1] text-[#1B1711] flex items-center justify-center p-6">
          <div className="xiphos-surface max-w-lg w-full rounded-xl p-6 space-y-4">
            <div className="flex items-center gap-3 text-[#B91C1C]">
              <AlertTriangle className="w-6 h-6 shrink-0" />
              <h1 className="font-display text-lg font-semibold text-[#1B1711]">
                Workspace Recovery Required
              </h1>
            </div>
            <p className="text-sm text-[#57534E] leading-relaxed break-words">
              {this.state.message}
            </p>
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="inline-flex items-center gap-2 px-4 py-2 text-sm font-semibold bg-[#8C6200] text-[#FAF8F1] rounded-lg hover:bg-[#704E00] transition-colors cursor-pointer"
            >
              <RefreshCw className="w-4 h-4" />
              Reload XIPHOS
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
