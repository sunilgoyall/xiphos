import React, { useMemo, useState } from 'react';
import { motion, useReducedMotion } from 'motion/react';
import { Shield, ShieldAlert, ShieldCheck, Swords, Zap } from 'lucide-react';
import type { NavSection, ThreatEvent } from '../types/xiphos';

interface FortressDefenseCanvasProps {
  threats: ThreatEvent[];
  activePlaybooks: number;
  quarantinedHosts: number;
  healthScore: number;
  onNavigate?: (nav: NavSection) => void;
  compact?: boolean;
}

interface DefenderNode {
  id: string;
  label: string;
  unitRole: string;
  nav: NavSection;
  x: number;
  y: number;
  angleDeg: number;
}

const PHALANX_WARRIORS: DefenderNode[] = [
  { id: 'vanguard', label: 'Live Monitor', unitRole: 'Vanguard Watch', nav: 'live-monitor', x: 326, y: 100, angleDeg: -135 },
  { id: 'playbooks', label: 'SOC Playbooks', unitRole: 'Quarantine Phalanx', nav: 'playbooks', x: 460, y: 80, angleDeg: -90 },
  { id: 'ai-oracle', label: 'AI Detection', unitRole: 'Behavioral Shield', nav: 'ai-detection', x: 594, y: 100, angleDeg: -45 },
  { id: 'malware', label: 'Malware Guard', unitRole: 'Static Rampart', nav: 'malware', x: 594, y: 244, angleDeg: 45 },
  { id: 'phishing', label: 'Phishing Shield', unitRole: 'Gatekeeper Ward', nav: 'phishing', x: 460, y: 264, angleDeg: 90 },
  { id: 'gmail', label: 'Gmail Sentinel', unitRole: 'Mail Bastion', nav: 'gmail', x: 326, y: 244, angleDeg: 135 },
];

interface HostileSignature {
  id: string;
  label: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Recon';
  startX: number;
  startY: number;
  impactX: number;
  impactY: number;
  defenderX: number;
  defenderY: number;
  intercepted: boolean;
  duration: number;
  delay: number;
}

const ATTACK_CORRIDORS = [
  { startX: 62, startY: 66, impactX: 258, impactY: 108, defIdx: 0 },
  { startX: 858, startY: 66, impactX: 662, impactY: 108, defIdx: 2 },
  { startX: 52, startY: 172, impactX: 245, impactY: 172, defIdx: 0 },
  { startX: 868, startY: 172, impactX: 675, impactY: 172, defIdx: 3 },
  { startX: 68, startY: 278, impactX: 258, impactY: 236, defIdx: 5 },
  { startX: 852, startY: 278, impactX: 662, impactY: 236, defIdx: 3 },
];

export const FortressDefenseCanvas: React.FC<FortressDefenseCanvasProps> = ({
  threats,
  activePlaybooks,
  quarantinedHosts,
  healthScore,
  onNavigate,
  compact = false,
}) => {
  const prefersReducedMotion = useReducedMotion();
  const [hoveredSector, setHoveredSector] = useState<string | null>(null);

  const defenseStats = useMemo(() => {
    const criticalCount = threats.filter((t) => t.severity === 'Critical').length;
    const blockedCount = threats.filter(
      (t) => t.status === 'Blocked' || t.status === 'Mitigated'
    ).length;
    const activeThreatCount = threats.filter(
      (t) => t.status === 'Active' || t.status === 'Investigating'
    ).length;
    const posture: 'FORTIFIED' | 'ENGAGED' | 'UNDER SIEGE' =
      criticalCount > 0 || activeThreatCount > 2
        ? 'UNDER SIEGE'
        : threats.length > 0
          ? 'ENGAGED'
          : 'FORTIFIED';

    return { criticalCount, blockedCount, activeThreatCount, posture };
  }, [threats]);

  // Build real-telemetry-driven hostile threat waves (or calm perimeter patrol probes when 0 threats)
  const hostiles = useMemo<HostileSignature[]>(() => {
    if (threats.length === 0) {
      return [0, 1, 4].map((corIdx, i) => {
        const c = ATTACK_CORRIDORS[corIdx];
        const def = PHALANX_WARRIORS[c.defIdx];
        return {
          id: `recon-${i}`,
          label: 'Perimeter Recon Probe',
          severity: 'Recon',
          startX: c.startX,
          startY: c.startY,
          impactX: c.impactX,
          impactY: c.impactY,
          defenderX: def.x,
          defenderY: def.y,
          intercepted: true,
          duration: 6.4 + i * 1.1,
          delay: i * 1.6,
        };
      });
    }

    return threats.slice(0, 6).map((t, idx) => {
      const c = ATTACK_CORRIDORS[idx % ATTACK_CORRIDORS.length];
      const def = PHALANX_WARRIORS[c.defIdx];
      return {
        id: t.id,
        label: t.category,
        severity: t.severity,
        startX: c.startX,
        startY: c.startY,
        impactX: c.impactX,
        impactY: c.impactY,
        defenderX: def.x,
        defenderY: def.y,
        intercepted: t.status === 'Blocked' || t.status === 'Mitigated' || Boolean(t.quarantinedAssetName),
        duration: t.severity === 'Critical' ? 3.2 : 4.6,
        delay: idx * 0.55,
      };
    });
  }, [threats]);

  const activeHoveredNode = PHALANX_WARRIORS.find((w) => w.id === hoveredSector);

  return (
    <section
      aria-label="XIPHOS Citadel Defense Perimeter Visualizer"
      className="xiphos-fortress-panel rounded-xl overflow-hidden text-[#FAF8F1]"
    >
      {/* Top Tactical Command Strip */}
      <div className="px-5 py-3.5 border-b border-[#B8860B]/30 flex flex-wrap items-center justify-between gap-3 bg-[#16120C]/80">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="w-8 h-8 rounded-lg bg-[#B8860B]/20 border border-[#D69E14]/50 flex items-center justify-center shrink-0">
            <Swords className="w-4 h-4 text-[#E5B53B]" />
          </div>
          <div className="min-w-0">
            <h2 className="font-display text-sm sm:text-base font-bold text-[#FAF8F1] tracking-tight truncate">
              XIPHOS Citadel Defense Perimeter
            </h2>
            <p className="text-[11px] text-[#CFC3A4] truncate">
              {compact
                ? 'Active phalanx defense modules guarding endpoints, telemetry & mail against inbound threats'
                : 'Live autonomous bastion formation · Click any phalanx defender node to enter its command module'}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-4 text-[11px] font-mono">
          <div className="flex items-center gap-1.5">
            {defenseStats.posture === 'UNDER SIEGE' ? (
              <ShieldAlert className="w-3.5 h-3.5 text-[#F87171]" />
            ) : (
              <ShieldCheck className="w-3.5 h-3.5 text-[#E5B53B]" />
            )}
            <span className="text-[#BDB090]">Posture:</span>
            <span
              className={`font-bold ${
                defenseStats.posture === 'UNDER SIEGE'
                  ? 'text-[#F87171]'
                  : defenseStats.posture === 'ENGAGED'
                    ? 'text-[#FBBF24]'
                    : 'text-[#4ADE80]'
              }`}
            >
              {defenseStats.posture}
            </span>
          </div>

          <span className="text-[#B8860B]/40 hidden sm:inline">|</span>

          <div className="hidden sm:flex items-center gap-1.5">
            <Shield className="w-3.5 h-3.5 text-[#E5B53B]" />
            <span className="text-[#BDB090]">Integrity:</span>
            <span className="font-bold text-[#FAF8F1] tabular-nums">{healthScore}%</span>
          </div>

          {!compact && (
            <>
              <span className="text-[#B8860B]/40 hidden md:inline">|</span>
              <div className="hidden md:flex items-center gap-1.5">
                <Zap className="w-3.5 h-3.5 text-[#E5B53B]" />
                <span className="text-[#BDB090]">Playbook Wards:</span>
                <span className="font-bold text-[#E5B53B] tabular-nums">{activePlaybooks}</span>
              </div>
              <span className="text-[#B8860B]/40 hidden lg:inline">|</span>
              <div className="hidden lg:flex items-center gap-1.5">
                <span className="text-[#BDB090]">Repelled:</span>
                <span className="font-bold text-[#4ADE80] tabular-nums">{defenseStats.blockedCount}</span>
                {quarantinedHosts > 0 && (
                  <span className="text-[#F87171] font-bold ml-1">
                    · {quarantinedHosts} Isolated
                  </span>
                )}
              </div>
            </>
          )}
        </div>
      </div>

      {/* Interactive Motion Graphics Battleground SVG */}
      <div className="relative px-3 py-2 sm:px-5 sm:py-3">
        <svg
          viewBox="0 0 920 344"
          className={`w-full h-auto ${compact ? 'max-h-[188px]' : 'max-h-[282px]'}`}
          role="img"
          aria-label="Animated cybersecurity citadel defended by armored phalanx modules intercepting hostile threat vectors"
        >
          <defs>
            <radialGradient id="fortressAura" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#D69E14" stopOpacity="0.34" />
              <stop offset="55%" stopColor="#B8860B" stopOpacity="0.11" />
              <stop offset="100%" stopColor="#1B1610" stopOpacity="0" />
            </radialGradient>
            <radialGradient id="citadelCore" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#F5D061" />
              <stop offset="65%" stopColor="#B8860B" />
              <stop offset="100%" stopColor="#694800" />
            </radialGradient>
            <linearGradient id="shieldGoldGrad" x1="0%" y1="0%" x2="0%" y2="100%">
              <stop offset="0%" stopColor="#F2C94C" />
              <stop offset="100%" stopColor="#9A6E00" />
            </linearGradient>
            <linearGradient id="monsterCrimsonGrad" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stopColor="#EF4444" />
              <stop offset="100%" stopColor="#7F1D1D" />
            </linearGradient>
            <linearGradient id="radarBeamGrad" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#D69E14" stopOpacity="0" />
              <stop offset="100%" stopColor="#E5B53B" stopOpacity="0.28" />
            </linearGradient>
          </defs>

          {/* Subtle Tactical Polar Coordinate Grid */}
          <g stroke="#B8860B" strokeOpacity="0.14" fill="none">
            <line x1="30" y1="172" x2="890" y2="172" strokeDasharray="4 6" />
            <line x1="460" y1="22" x2="460" y2="322" strokeDasharray="4 6" />
            <ellipse cx="460" cy="172" rx="225" ry="126" strokeDasharray="3 6" />
            <ellipse cx="460" cy="172" rx="335" ry="148" strokeOpacity="0.09" />
          </g>

          {/* Central Golden Citadel Glow */}
          <circle cx="460" cy="172" r="142" fill="url(#fortressAura)" />

          {/* Rotating Tactical Perimeter Radar Sweep */}
          {!prefersReducedMotion && (
            <motion.g
              style={{ transformOrigin: '460px 172px' }}
              animate={{ rotate: 360 }}
              transition={{ duration: 16, repeat: Infinity, ease: 'linear' }}
            >
              <path
                d="M460 172 L585 107 A145 145 0 0 1 605 172 Z"
                fill="url(#radarBeamGrad)"
              />
            </motion.g>
          )}

          {/* Outer Rotating Golden Shield Wall Rings */}
          <motion.circle
            cx="460"
            cy="172"
            r="128"
            fill="none"
            stroke="#D69E14"
            strokeWidth="1.5"
            strokeOpacity="0.45"
            strokeDasharray="18 10 6 10"
            style={{ transformOrigin: '460px 172px' }}
            animate={prefersReducedMotion ? undefined : { rotate: 360 }}
            transition={{ duration: 48, repeat: Infinity, ease: 'linear' }}
          />
          <motion.circle
            cx="460"
            cy="172"
            r="102"
            fill="none"
            stroke="#B8860B"
            strokeWidth="1.2"
            strokeOpacity="0.55"
            strokeDasharray="10 8"
            style={{ transformOrigin: '460px 172px' }}
            animate={prefersReducedMotion ? undefined : { rotate: -360 }}
            transition={{ duration: 34, repeat: Infinity, ease: 'linear' }}
          />

          {/* Phalanx Energy Wall Connecting All 6 Warriors Around the Fort */}
          <polygon
            points={PHALANX_WARRIORS.map((w) => `${w.x},${w.y}`).join(' ')}
            fill="rgba(184, 134, 11, 0.08)"
            stroke="#D69E14"
            strokeWidth="1.6"
            strokeOpacity="0.65"
          />

          {/* Radial Defense Beams Linking Citadel Keep to Warriors */}
          {PHALANX_WARRIORS.map((w) => (
            <line
              key={`link-${w.id}`}
              x1="460"
              y1="172"
              x2={w.x}
              y2={w.y}
              stroke="#D69E14"
              strokeWidth="1.1"
              strokeOpacity={hoveredSector === w.id ? '0.95' : '0.32'}
              strokeDasharray="4 4"
            />
          ))}

          {/* CENTRAL FORTIFIED XIPHOS CITADEL / BASTION KEEP */}
          <g transform="translate(460, 172)">
            {/* Outer Octagonal Castle Rampart Walls */}
            <polygon
              points="0,-58 41,-41 58,0 41,41 0,58 -41,41 -58,0 -41,-41"
              fill="#241D12"
              stroke="#D69E14"
              strokeWidth="2.4"
            />
            {/* Corner Bastion Watchtowers */}
            {[
              [-41, -41],
              [41, -41],
              [41, 41],
              [-41, 41],
              [0, -58],
              [58, 0],
              [0, 58],
              [-58, 0],
            ].map(([bx, by], i) => (
              <rect
                key={`tower-${i}`}
                x={bx - 5}
                y={by - 5}
                width="10"
                height="10"
                rx="1.5"
                fill="#B8860B"
                stroke="#F5D061"
                strokeWidth="1"
              />
            ))}
            {/* Inner Fortified Keep */}
            <polygon
              points="0,-38 27,-27 38,0 27,27 0,38 -27,27 -38,0 -27,-27"
              fill="#18130C"
              stroke="#E5B53B"
              strokeWidth="1.5"
            />
            {/* Citadel Shield Emblem + Xiphos Blade Core */}
            <path
              d="M0,-24 L18,-16 V-1 C18,11 10,20 0,24 C-10,20 -18,11 -18,-1 V-16 Z"
              fill="url(#citadelCore)"
              stroke="#FAF8F1"
              strokeWidth="1.1"
            />
            <path d="M0,-16 L3.6,-3 L0,17 L-3.6,-3 Z" fill="#1B1610" />
            <path d="M-8,-1 H8" stroke="#1B1610" strokeWidth="2.2" strokeLinecap="round" />
            <path d="M0,-13 V14" stroke="#FAF8F1" strokeWidth="0.9" strokeOpacity="0.8" />
          </g>

          {/* INCOMING HOSTILE MONSTERS / CYBER THREAT VECTORS & INTERCEPTION ARCS */}
          {hostiles.map((h) => {
            const isCrit = h.severity === 'Critical';
            const isRecon = h.severity === 'Recon';
            const accent = isCrit ? '#EF4444' : isRecon ? '#D97706' : '#F97316';

            return (
              <g key={h.id}>
                {/* Dotted Attack Corridor */}
                <line
                  x1={h.startX}
                  y1={h.startY}
                  x2={h.impactX}
                  y2={h.impactY}
                  stroke={accent}
                  strokeWidth={isCrit ? '1.6' : '1.1'}
                  strokeOpacity={isRecon ? '0.28' : '0.52'}
                  strokeDasharray="4 6"
                />

                {/* Golden Counter-Spear Interception Beam from Phalanx Warrior */}
                {!prefersReducedMotion && (
                  <motion.line
                    x1={h.defenderX}
                    y1={h.defenderY}
                    x2={h.impactX}
                    y2={h.impactY}
                    stroke="#F2C94C"
                    strokeWidth="2"
                    strokeLinecap="round"
                    initial={{ opacity: 0 }}
                    animate={{ opacity: [0, 0, 0.95, 0] }}
                    transition={{
                      duration: h.duration,
                      delay: h.delay,
                      repeat: Infinity,
                      times: [0, 0.62, 0.74, 0.92],
                    }}
                  />
                )}

                {/* Shield Deflection Shockwave Ring at Impact Perimeter */}
                {!prefersReducedMotion && (
                  <motion.circle
                    cx={h.impactX}
                    cy={h.impactY}
                    r={6}
                    fill="none"
                    stroke="#E5B53B"
                    strokeWidth="2"
                    initial={{ scale: 0.4, opacity: 0 }}
                    animate={{ scale: [0.4, 0.4, 2.4, 3.1], opacity: [0, 0, 0.9, 0] }}
                    transition={{
                      duration: h.duration,
                      delay: h.delay,
                      repeat: Infinity,
                      times: [0, 0.62, 0.78, 0.95],
                    }}
                    style={{ transformOrigin: `${h.impactX}px ${h.impactY}px` }}
                  />
                )}

                {/* Animated Hostile Cyber-Beast / Monster Silhouette Advancing Toward the Fort */}
                <motion.g
                  initial={{ x: h.startX, y: h.startY, opacity: isRecon ? 0.65 : 0.95 }}
                  animate={
                    prefersReducedMotion
                      ? { x: (h.startX + h.impactX) / 2, y: (h.startY + h.impactY) / 2, opacity: 0.85 }
                      : {
                          x: [h.startX, h.impactX, h.impactX],
                          y: [h.startY, h.impactY, h.impactY],
                          opacity: [0.15, isRecon ? 0.7 : 1, 0],
                          scale: [0.85, 1.05, 0.4],
                        }
                  }
                  transition={{
                    duration: h.duration,
                    delay: h.delay,
                    repeat: Infinity,
                    times: [0, 0.68, 0.9],
                    ease: 'easeIn',
                  }}
                >
                  {/* Horned Angular Cyber-Monster Crest */}
                  <polygon
                    points="0,-13 11,-7 15,2 8,10 0,6 -8,10 -15,2 -11,-7"
                    fill="url(#monsterCrimsonGrad)"
                    stroke={accent}
                    strokeWidth="1.2"
                  />
                  {/* Jagged Horns / Claws */}
                  <path
                    d="M-10,-8 L-15,-16 L-5,-11 M10,-8 L15,-16 L5,-11"
                    stroke={accent}
                    strokeWidth="1.4"
                    fill="none"
                    strokeLinecap="round"
                  />
                  {/* Glowing Hostile Eyes */}
                  <polygon points="-5,-2 -2,-1 -4,2" fill="#FEF08A" />
                  <polygon points="5,-2 2,-1 4,2" fill="#FEF08A" />
                </motion.g>

                {/* Outer Corridor Source Tag */}
                <text
                  x={h.startX + (h.startX < 460 ? 22 : -22)}
                  y={h.startY + 4}
                  textAnchor={h.startX < 460 ? 'start' : 'end'}
                  fill={isRecon ? '#9C8F70' : '#FCA5A5'}
                  fontSize="9.5"
                  fontFamily="JetBrains Mono, monospace"
                  fontWeight="600"
                >
                  {isRecon ? 'OUTER PERIMETER' : `${h.severity.toUpperCase()} · ${h.label.slice(0, 14)}`}
                </text>
              </g>
            );
          })}

          {/* 6 ARMORED PHALANX WARRIOR DEFENDERS STATIONED ON THE RAMPART */}
          {PHALANX_WARRIORS.map((w) => {
            const isHovered = hoveredSector === w.id;
            const isLeft = w.x < 460;
            const isCenter = w.x === 460;
            const labelX = isCenter ? w.x : isLeft ? w.x - 28 : w.x + 28;
            const labelY = isCenter ? (w.y < 172 ? w.y - 44 : w.y + 36) : w.y - 2;
            const anchor = isCenter ? 'middle' : isLeft ? 'end' : 'start';

            return (
              <g
                key={w.id}
                className={onNavigate ? 'cursor-pointer' : undefined}
                onMouseEnter={() => setHoveredSector(w.id)}
                onMouseLeave={() => setHoveredSector(null)}
                onClick={() => onNavigate?.(w.nav)}
                role={onNavigate ? 'button' : undefined}
                tabIndex={onNavigate ? 0 : undefined}
                aria-label={`${w.label} — ${w.unitRole}`}
                onKeyDown={(e) => {
                  if (onNavigate && (e.key === 'Enter' || e.key === ' ')) {
                    e.preventDefault();
                    onNavigate(w.nav);
                  }
                }}
              >
                {/* Warrior Shield Aura */}
                <circle
                  cx={w.x}
                  cy={w.y}
                  r={isHovered ? 23 : 19}
                  fill={isHovered ? 'rgba(214, 158, 20, 0.28)' : 'rgba(184, 134, 11, 0.14)'}
                  stroke="#E5B53B"
                  strokeWidth={isHovered ? '1.8' : '1'}
                  strokeOpacity={isHovered ? '0.95' : '0.45'}
                />

                {/* Spartan Hoplite Warrior Silhouette + Tower Shield + Spear */}
                <g transform={`translate(${w.x}, ${w.y})`}>
                  {/* Forward Defense Spear */}
                  <line
                    x1={isLeft ? 8 : -8}
                    y1="10"
                    x2={isLeft ? -14 : 14}
                    y2="-14"
                    stroke="#FAF8F1"
                    strokeWidth="1.6"
                    strokeLinecap="round"
                  />
                  {/* Crested Spartan Helmet */}
                  <path
                    d="M-6,-11 C-6,-17 6,-17 6,-11 L5,-6 H-5 Z"
                    fill="#D69E14"
                    stroke="#FAF8F1"
                    strokeWidth="0.8"
                  />
                  <path
                    d="M0,-18 C-4,-18 -7,-15 -8,-12 L0,-14 L8,-12 C7,-15 4,-18 0,-18 Z"
                    fill="#B91C1C"
                  />
                  {/* Armored Tower Shield */}
                  <path
                    d="M0,-6 L10,-2 V6 C10,11 5,15 0,17 C-5,15 -10,11 -10,6 V-2 Z"
                    fill="url(#shieldGoldGrad)"
                    stroke="#1B1610"
                    strokeWidth="1.2"
                  />
                  {/* Shield Lambda Chevron */}
                  <path
                    d="M-4.2,9 L0,0 L4.2,9"
                    fill="none"
                    stroke="#1B1610"
                    strokeWidth="1.8"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                  />
                </g>

                {/* Module Label */}
                <text
                  x={labelX}
                  y={labelY}
                  textAnchor={anchor}
                  fill={isHovered ? '#F5D061' : '#FAF8F1'}
                  fontSize="11"
                  fontWeight="700"
                  fontFamily="Plus Jakarta Sans, sans-serif"
                >
                  {w.label}
                </text>
                <text
                  x={labelX}
                  y={labelY + 13}
                  textAnchor={anchor}
                  fill="#C4B692"
                  fontSize="9.5"
                  fontFamily="JetBrains Mono, monospace"
                >
                  {w.unitRole}
                </text>
              </g>
            );
          })}
        </svg>

        {/* Bottom Legend & Active Hover Readout */}
        <div className="px-2 pb-1.5 pt-1 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono border-t border-[#B8860B]/20 text-[#C9BC9A]">
          <div className="flex flex-wrap items-center gap-4">
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-xs bg-[#D69E14]" />
              Phalanx Defenders (6 Active Modules)
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-xs bg-[#DC2626]" />
              Hostile Vectors ({threats.length > 0 ? `${threats.length} Tracked` : '0 Active · Recon Patrol'})
            </span>
          </div>
          <span className="text-[#E5B53B]">
            {activeHoveredNode
              ? `Click to enter ${activeHoveredNode.label} (${activeHoveredNode.unitRole}) →`
              : onNavigate
                ? 'Select any golden defender shield to jump to its SOC module'
                : 'Real-time AI & SOAR Fortress Protection'}
          </span>
        </div>
      </div>
    </section>
  );
};
