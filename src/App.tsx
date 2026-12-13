import React, { useEffect, useMemo, useState } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import {
  Activity,
  Bell,
  Bot,
  BrainCircuit,
  Bug,
  ChevronLeft,
  ChevronRight,
  Crosshair,
  FileBarChart2,
  FileSearch,
  Globe,
  LayoutDashboard,
  Link2,
  LogOut,
  Mail,
  Menu,
  Network,
  ScrollText,
  Search,
  Server,
  Settings,
  ShieldAlert,
  X,
  Zap,
} from 'lucide-react';
import { ErrorBoundary } from './components/ErrorBoundary';
import { XiphosLogo } from './components/XiphosLogo';
import { AuthGate } from './components/AuthGate';
import { XiphosProvider, useXiphos } from './context/XiphosContext';
import { OverviewView } from './views/OverviewView';
import { LiveMonitorView } from './views/LiveMonitorView';
import { AIDetectionView } from './views/AIDetectionView';
import { NetworkAnalyzerView } from './views/NetworkAnalyzerView';
import { MalwareAnalysisView, PhishingDetectionView } from './views/MalwarePhishingViews';
import { GmailSecurityView } from './views/GmailSecurityView';
import {
  LogAnalyzerView,
  ThreatIntelligenceView,
  VulnerabilityScannerView,
} from './views/VulnLogIntelViews';
import {
  AIAssistantView,
  AssetManagementView,
  IncidentResponseView,
  ThreatHuntingView,
} from './views/OperationsViews';
import {
  NotificationsView,
  ReportsView,
  SettingsView,
} from './views/ReportsNotificationsSettingsViews';
import { PlaybooksView } from './views/PlaybooksView';
import type { NavSection } from './types/xiphos';

interface NavItem {
  id: NavSection;
  label: string;
  icon: React.FC<{ className?: string }>;
}

const NAV_ITEMS: NavItem[] = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'live-monitor', label: 'Live Threat Monitor', icon: Activity },
  { id: 'ai-detection', label: 'AI Threat Detection', icon: BrainCircuit },
  { id: 'network', label: 'Network Analyzer', icon: Network },
  { id: 'malware', label: 'Malware Analysis', icon: FileSearch },
  { id: 'phishing', label: 'Phishing Detection', icon: Link2 },
  { id: 'gmail', label: 'Gmail Security', icon: Mail },
  { id: 'vulnerabilities', label: 'Vulnerability Scanner', icon: Bug },
  { id: 'logs', label: 'Log Analyzer', icon: ScrollText },
  { id: 'threat-intel', label: 'Threat Intelligence', icon: Globe },
  { id: 'incidents', label: 'Incident Response', icon: ShieldAlert },
  { id: 'playbooks', label: 'SOC Playbooks', icon: Zap },
  { id: 'threat-hunting', label: 'Threat Hunting', icon: Crosshair },
  { id: 'assets', label: 'Asset Management', icon: Server },
  { id: 'ai-assistant', label: 'AI Security Assistant', icon: Bot },
  { id: 'reports', label: 'Reports', icon: FileBarChart2 },
  { id: 'notifications', label: 'Notifications', icon: Bell },
  { id: 'settings', label: 'Settings', icon: Settings },
];

const XiphosShell: React.FC = () => {
  const {
    user,
    authReady,
    wsConnected,
    activeNav,
    setActiveNav,
    globalSearch,
    setGlobalSearch,
    threats,
    incidents,
    assets,
    notifications,
    enterDemoSession,
    signOutSession,
  } = useXiphos();

  const [collapsed, setCollapsed] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [searchFocused, setSearchFocused] = useState(false);
  const [clock, setClock] = useState(() => new Date());

  useEffect(() => {
    const timer = setInterval(() => setClock(new Date()), 1000);
    return () => clearInterval(timer);
  }, []);

  const unreadCount = useMemo(() => notifications.filter((n) => !n.read).length, [notifications]);

  const searchHits = useMemo(() => {
    const q = globalSearch.trim().toLowerCase();
    if (!q) return [];
    const hits: { label: string; meta: string; nav: NavSection }[] = [];
    for (const item of NAV_ITEMS) {
      if (item.label.toLowerCase().includes(q)) {
        hits.push({ label: item.label, meta: 'Module', nav: item.id });
      }
    }
    for (const t of threats) {
      if (t.title.toLowerCase().includes(q) || t.sourceIp.toLowerCase().includes(q)) {
        hits.push({ label: t.title, meta: `Threat · ${t.sourceIp}`, nav: 'live-monitor' });
      }
    }
    for (const inc of incidents) {
      if (inc.title.toLowerCase().includes(q) || inc.id.toLowerCase().includes(q)) {
        hits.push({ label: inc.title, meta: `Incident · ${inc.status}`, nav: 'incidents' });
      }
    }
    for (const a of assets) {
      if (a.name.toLowerCase().includes(q) || a.ipOrHost.toLowerCase().includes(q)) {
        hits.push({ label: a.name, meta: `Asset · ${a.ipOrHost}`, nav: 'assets' });
      }
    }
    return hits.slice(0, 8);
  }, [globalSearch, threats, incidents, assets]);

  useEffect(() => {
    window.scrollTo({ top: 0, left: 0 });
  }, [activeNav, user?.uid]);

  if (!authReady) {
    return (
      <div className="min-h-screen bg-[#F3EFE4] flex flex-col items-center justify-center gap-4 p-6">
        <XiphosLogo size="lg" showWordmark showTagline />
        <p className="text-xs font-mono text-[#5C5344]">Initializing citadel defense telemetry &amp; authentication...</p>
      </div>
    );
  }

  if (!user) {
    return <AuthGate onEnterDemo={enterDemoSession} />;
  }

  const renderPage = () => {
    switch (activeNav) {
      case 'overview':
        return <OverviewView />;
      case 'live-monitor':
        return <LiveMonitorView />;
      case 'ai-detection':
        return <AIDetectionView />;
      case 'network':
        return <NetworkAnalyzerView />;
      case 'malware':
        return <MalwareAnalysisView />;
      case 'phishing':
        return <PhishingDetectionView />;
      case 'gmail':
        return <GmailSecurityView />;
      case 'vulnerabilities':
        return <VulnerabilityScannerView />;
      case 'logs':
        return <LogAnalyzerView />;
      case 'threat-intel':
        return <ThreatIntelligenceView />;
      case 'incidents':
        return <IncidentResponseView />;
      case 'playbooks':
        return <PlaybooksView />;
      case 'threat-hunting':
        return <ThreatHuntingView />;
      case 'assets':
        return <AssetManagementView />;
      case 'ai-assistant':
        return <AIAssistantView />;
      case 'reports':
        return <ReportsView />;
      case 'notifications':
        return <NotificationsView />;
      case 'settings':
        return <SettingsView />;
    }
  };

  return (
    <div className="min-h-screen bg-[#F3EFE4] text-[#1B1711] flex flex-col">
      {/* Top Application Header */}
      <header className="sticky top-0 z-30 h-14 bg-[#FAF8F1]/95 backdrop-blur-md border-b border-[#DDD2B6] px-4 flex items-center justify-between gap-4">
        <div className="flex items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={() => setMobileMenuOpen((v) => !v)}
            aria-label="Toggle navigation menu"
            className="lg:hidden p-2 rounded-lg text-[#5C5344] hover:bg-[#F1E4BE] hover:text-[#1B1711] cursor-pointer"
          >
            {mobileMenuOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
          </button>
          <button
            type="button"
            onClick={() => setActiveNav('overview')}
            className="cursor-pointer focus-visible:outline-none"
            aria-label="XIPHOS Overview"
          >
            <XiphosLogo size="sm" showWordmark />
          </button>
        </div>

        {/* Global Search */}
        <div className="relative flex-1 max-w-md hidden sm:block">
          <Search className="w-4 h-4 text-[#7D7159] absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={globalSearch}
            onFocus={() => setSearchFocused(true)}
            onBlur={() => setTimeout(() => setSearchFocused(false), 180)}
            onChange={(e) => setGlobalSearch(e.target.value)}
            placeholder="Search threats, IPs, incidents, assets, or modules..."
            aria-label="Global SOC search"
            className="w-full pl-9 pr-3 py-1.5 bg-white border border-[#D8CBA8] rounded-lg text-xs text-[#1B1711] placeholder:text-[#7D7159] focus:outline-none focus:border-[#996E00]"
          />
          {searchFocused && searchHits.length > 0 && (
            <div className="absolute left-0 right-0 mt-1.5 bg-white border border-[#D8CBA8] rounded-lg shadow-lg overflow-hidden z-40">
              {searchHits.map((hit, idx) => (
                <button
                  key={idx}
                  type="button"
                  onMouseDown={() => {
                    setActiveNav(hit.nav);
                    setGlobalSearch('');
                  }}
                  className="w-full text-left px-3 py-2 hover:bg-[#F5ECD2] flex items-center justify-between gap-2 text-xs cursor-pointer"
                >
                  <span className="text-[#1B1711] font-medium truncate">{hit.label}</span>
                  <span className="font-mono text-[11px] text-[#785300] shrink-0">{hit.meta}</span>
                </button>
              ))}
            </div>
          )}
        </div>

        {/* Right Controls: Monitoring Status, Time, Notifications, Profile */}
        <div className="flex items-center gap-4 shrink-0 text-xs">
          <div className="hidden xl:flex items-center gap-2 text-[#5C5344] font-mono">
            <span
              className={`w-2 h-2 rounded-full ${wsConnected ? 'bg-[#15803D]' : 'bg-[#B8860B]'}`}
              aria-hidden="true"
            />
            <span className="whitespace-nowrap">
              {wsConnected ? 'Monitor Active' : 'Syncing'}
            </span>
          </div>

          <span className="hidden md:inline font-mono tabular-nums text-[#5C5344] whitespace-nowrap">
            {clock.toLocaleDateString(undefined, { month: 'short', day: 'numeric' })} ·{' '}
            {clock.toLocaleTimeString(undefined, { hour12: false })}
          </span>

          <button
            type="button"
            onClick={() => setActiveNav('notifications')}
            aria-label={`Notifications (${unreadCount} unread)`}
            className="relative p-2 rounded-lg text-[#5C5344] hover:bg-[#F1E4BE] hover:text-[#1B1711] transition-colors cursor-pointer"
          >
            <Bell className="w-4 h-4" />
            {unreadCount > 0 && (
              <span className="absolute -top-0.5 -right-0.5 min-w-[16px] h-4 px-1 rounded-full bg-[#B91C1C] text-white font-mono text-[10px] font-bold flex items-center justify-center">
                {unreadCount}
              </span>
            )}
          </button>

          <div className="flex items-center gap-2.5 pl-3 border-l border-[#DDD2B6]">
            <div className="hidden sm:block text-right leading-tight">
              <p className="text-xs font-semibold text-[#1B1711] max-w-[150px] truncate">{user.displayName}</p>
              <p className="text-[11px] text-[#785300] font-mono font-semibold">{user.role}</p>
            </div>
            <button
              type="button"
              onClick={signOutSession}
              aria-label="Sign out"
              title="Sign out"
              className="p-2 rounded-lg text-[#5C5344] hover:text-[#1B1711] hover:bg-[#F1E4BE] transition-colors cursor-pointer"
            >
              <LogOut className="w-4 h-4" />
            </button>
          </div>
        </div>
      </header>

      {/* Main Workspace Container */}
      <div className="flex flex-1 min-h-0">
        {/* Desktop Collapsible Sidebar */}
        <aside
          className={`hidden lg:flex lg:sticky lg:top-14 lg:h-[calc(100vh-3.5rem)] flex-col shrink-0 bg-[#FAF8F1] border-r border-[#DDD2B6] transition-[width] duration-200 ${
            collapsed ? 'w-[68px]' : 'w-[244px]'
          }`}
        >
          <div className="flex items-center justify-between px-3 py-3 border-b border-[#E8DEC3]">
            {!collapsed && (
              <span className="text-[11px] font-mono font-semibold uppercase tracking-wider text-[#785300] px-1 truncate">
                SOC Modules
              </span>
            )}
            <button
              type="button"
              onClick={() => setCollapsed((c) => !c)}
              aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
              className="p-1.5 rounded-md text-[#5C5344] hover:text-[#1B1711] hover:bg-[#F1E4BE] cursor-pointer ml-auto"
            >
              {collapsed ? <ChevronRight className="w-4 h-4" /> : <ChevronLeft className="w-4 h-4" />}
            </button>
          </div>

          <nav aria-label="Main SOC Navigation" className="flex-1 overflow-y-auto py-2 px-2 space-y-0.5">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const isActive = activeNav === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveNav(item.id)}
                  title={collapsed ? item.label : undefined}
                  aria-current={isActive ? 'page' : undefined}
                  className={`relative w-full flex items-center gap-2.5 px-2.5 py-2 rounded-lg text-xs font-medium transition-colors cursor-pointer ${
                    isActive
                      ? 'bg-[#EFE3BE] text-[#634300] font-semibold'
                      : 'text-[#5C5344] hover:bg-[#F3EBD3] hover:text-[#1B1711]'
                  }`}
                >
                  {isActive && (
                    <motion.span
                      layoutId="xiphos-active-rail"
                      transition={{ duration: 0.2, ease: [0.16, 1, 0.3, 1] }}
                      className="absolute left-0 top-1.5 bottom-1.5 w-[3px] rounded-r bg-[#8C6200]"
                    />
                  )}
                  <Icon className={`w-4 h-4 shrink-0 ${isActive ? 'text-[#8C6200]' : 'text-[#7D7159]'}`} />
                  {!collapsed && <span className="truncate whitespace-nowrap">{item.label}</span>}
                  {!collapsed && item.id === 'notifications' && unreadCount > 0 && (
                    <span className="ml-auto font-mono text-[11px] font-semibold text-[#B91C1C]">{unreadCount}</span>
                  )}
                </button>
              );
            })}
          </nav>

          {!collapsed && (
            <div className="p-3 border-t border-[#E8DEC3] bg-[#F3EFE4]/70">
              <XiphosLogo size="sm" showWordmark={false} />
              <p className="text-[11px] text-[#5C5344] mt-1.5 leading-snug">
                Intelligence Against Digital Threats.
              </p>
            </div>
          )}
        </aside>

        {/* Mobile Drawer */}
        <AnimatePresence>
          {mobileMenuOpen && (
            <div className="fixed inset-0 z-40 lg:hidden flex">
              <motion.div
                initial={{ opacity: 0 }}
                animate={{ opacity: 1 }}
                exit={{ opacity: 0 }}
                transition={{ duration: 0.16 }}
                className="fixed inset-0 bg-[#1B1711]/45 backdrop-blur-xs"
                onClick={() => setMobileMenuOpen(false)}
                aria-hidden="true"
              />
              <motion.aside
                initial={{ x: -260 }}
                animate={{ x: 0 }}
                exit={{ x: -260 }}
                transition={{ duration: 0.2, ease: [0.16, 1, 0.3, 1] }}
                className="relative z-50 w-64 max-w-[82vw] bg-[#FAF8F1] border-r border-[#DDD2B6] flex flex-col h-full shadow-xl"
              >
                <div className="flex items-center justify-between px-4 py-3.5 border-b border-[#E8DEC3]">
                  <XiphosLogo size="sm" showWordmark />
                  <button
                    type="button"
                    onClick={() => setMobileMenuOpen(false)}
                    aria-label="Close navigation menu"
                    className="p-1.5 text-[#5C5344] hover:text-[#1B1711]"
                  >
                    <X className="w-5 h-5" />
                  </button>
                </div>
                <nav aria-label="Mobile SOC Navigation" className="flex-1 overflow-y-auto p-2 space-y-0.5">
                  {NAV_ITEMS.map((item) => {
                    const Icon = item.icon;
                    const isActive = activeNav === item.id;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        onClick={() => {
                          setActiveNav(item.id);
                          setMobileMenuOpen(false);
                        }}
                        className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium ${
                          isActive
                            ? 'bg-[#EFE3BE] text-[#634300] font-semibold'
                            : 'text-[#5C5344] hover:bg-[#F3EBD3]'
                        }`}
                      >
                        <Icon className={`w-4 h-4 shrink-0 ${isActive ? 'text-[#8C6200]' : 'text-[#7D7159]'}`} />
                        <span className="truncate">{item.label}</span>
                      </button>
                    );
                  })}
                </nav>
              </motion.aside>
            </div>
          )}
        </AnimatePresence>

        {/* Main Viewport with Smooth Motion Transitions */}
        <main className="flex-1 min-w-0 p-4 sm:p-6 lg:p-7 xiphos-grid-bg">
          <div className="max-w-[1440px] mx-auto">
            <motion.div
              key={activeNav}
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.16, ease: [0.16, 1, 0.3, 1] }}
            >
              {renderPage()}
            </motion.div>
          </div>
        </main>
      </div>
    </div>
  );
};

export default function App() {
  return (
    <ErrorBoundary>
      <XiphosProvider>
        <XiphosShell />
      </XiphosProvider>
    </ErrorBoundary>
  );
}
