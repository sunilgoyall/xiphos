import React, { useMemo, useState } from 'react';
import type { ThreatEvent } from '../types/xiphos';

interface GlobalThreatMapProps {
  threats: ThreatEvent[];
}

interface RegionMeta {
  name: string;
  cx: number;
  cy: number;
  path: string;
  countries: string;
}

const REGIONS: RegionMeta[] = [
  {
    name: 'North America',
    cx: 215,
    cy: 135,
    countries: 'US · CA · MX',
    path: 'M95,70 L175,55 L265,65 L295,115 L255,160 L220,190 L175,185 L145,155 L110,125 Z',
  },
  {
    name: 'South America',
    cx: 292,
    cy: 265,
    countries: 'BR · AR · CL · CO',
    path: 'M248,205 L302,208 L342,248 L322,315 L286,350 L262,310 L254,252 Z',
  },
  {
    name: 'Europe',
    cx: 485,
    cy: 112,
    countries: 'DE · NL · GB · FR · SE',
    path: 'M430,78 L495,62 L555,75 L548,132 L495,146 L442,138 L425,112 Z',
  },
  {
    name: 'Africa',
    cx: 495,
    cy: 235,
    countries: 'ZA · NG · EG · KE',
    path: 'M435,165 L525,160 L562,210 L535,295 L485,322 L452,272 L426,215 Z',
  },
  {
    name: 'Middle East',
    cx: 582,
    cy: 170,
    countries: 'AE · SA · IL · TR',
    path: 'M550,140 L618,142 L628,188 L576,202 L552,175 Z',
  },
  {
    name: 'Asia-Pacific',
    cx: 725,
    cy: 165,
    countries: 'SG · JP · IN · AU · KR',
    path: 'M618,75 L775,78 L830,138 L815,215 L765,245 L730,222 L655,218 L628,155 Z M745,265 L825,268 L835,322 L765,332 L740,300 Z',
  },
];

export const GlobalThreatMap: React.FC<GlobalThreatMapProps> = ({ threats }) => {
  const [selectedRegion, setSelectedRegion] = useState<string>('All Regions');

  const statsByRegion = useMemo(() => {
    const map = new Map<
      string,
      { total: number; critical: number; high: number; states: Set<string>; items: ThreatEvent[] }
    >();
    for (const r of REGIONS) {
      map.set(r.name, { total: 0, critical: 0, high: 0, states: new Set(), items: [] });
    }
    for (const t of threats) {
      const bucket = map.get(t.region) ?? map.get('North America')!;
      bucket.total++;
      if (t.severity === 'Critical') bucket.critical++;
      if (t.severity === 'High') bucket.high++;
      bucket.states.add(t.dataState);
      bucket.items.push(t);
    }
    return map;
  }, [threats]);

  const activeDetails =
    selectedRegion === 'All Regions'
      ? threats.slice(0, 4)
      : statsByRegion.get(selectedRegion)?.items ?? [];

  return (
    <div className="xiphos-surface rounded-xl p-5 flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="font-display text-base font-semibold text-[#1B1711]">
            Global Threat Intelligence Map
          </h3>
          <p className="text-xs text-[#5C5344] mt-0.5">
            Geographically aggregated telemetry · Click any region to inspect · Attribution reflects recorded events only
          </p>
        </div>
        <div className="flex items-center gap-3 text-xs text-[#57534E]">
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-sm bg-[#B91C1C]" /> Critical
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-sm bg-[#D97706]" /> Elevated
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-sm bg-[#B8860B]" /> Monitored
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-center">
        <div className="xl:col-span-8 bg-[#FAF8F1] border border-[#DDD2B6] rounded-lg p-3 overflow-hidden">
          <svg
            viewBox="0 0 920 380"
            className="w-full h-auto max-h-[290px]"
            role="img"
            aria-label="Interactive regional cybersecurity threat activity map"
          >
            {/* Subtle Latitude/Longitude Grid */}
            {[95, 190, 285].map((y) => (
              <line key={y} x1="20" y1={y} x2="900" y2={y} stroke="#E5DAC0" strokeDasharray="3 5" strokeWidth="0.9" />
            ))}
            {[180, 360, 540, 720].map((x) => (
              <line key={x} x1={x} y1="20" x2={x} y2="360" stroke="#E5DAC0" strokeDasharray="3 5" strokeWidth="0.9" />
            ))}

            {REGIONS.map((region) => {
              const stat = statsByRegion.get(region.name)!;
              const isSelected = selectedRegion === region.name;
              const fillColor =
                stat.critical > 0
                  ? 'rgba(220, 38, 38, 0.22)'
                  : stat.high > 0
                    ? 'rgba(217, 119, 6, 0.24)'
                    : stat.total > 0
                      ? 'rgba(245, 184, 0, 0.34)'
                      : '#F2ECDB';
              const strokeColor = isSelected
                ? '#B47B00'
                : stat.critical > 0
                  ? '#DC2626'
                  : stat.high > 0
                    ? '#D97706'
                    : stat.total > 0
                      ? '#CA9400'
                      : '#D6C8A5';

              return (
                <g
                  key={region.name}
                  className="cursor-pointer transition-opacity"
                  onClick={() =>
                    setSelectedRegion((prev) => (prev === region.name ? 'All Regions' : region.name))
                  }
                >
                  <path
                    d={region.path}
                    fill={fillColor}
                    stroke={strokeColor}
                    strokeWidth={isSelected ? 2.2 : 1.2}
                  />
                  {stat.total > 0 ? (
                    <g>
                      <circle
                        cx={region.cx}
                        cy={region.cy}
                        r={10 + Math.min(12, stat.total * 3)}
                        fill={stat.critical > 0 ? '#DC2626' : stat.high > 0 ? '#D97706' : '#EAB308'}
                        fillOpacity="0.22"
                      />
                      <circle
                        cx={region.cx}
                        cy={region.cy}
                        r="6"
                        fill={stat.critical > 0 ? '#DC2626' : stat.high > 0 ? '#D97706' : '#B47B00'}
                      />
                      <text
                        x={region.cx}
                        y={region.cy - 14}
                        textAnchor="middle"
                        fill="#181512"
                        fontSize="11"
                        fontWeight="600"
                      >
                        {region.name} ({stat.total})
                      </text>
                    </g>
                  ) : (
                    <text
                      x={region.cx}
                      y={region.cy + 4}
                      textAnchor="middle"
                      fill="#7D7466"
                      fontSize="10"
                      fontWeight="500"
                    >
                      {region.name}
                    </text>
                  )}
                </g>
              );
            })}
          </svg>
        </div>

        <div className="xl:col-span-4 space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold text-[#1B1711]">
              {selectedRegion} Activity
            </span>
            {selectedRegion !== 'All Regions' && (
              <button
                type="button"
                onClick={() => setSelectedRegion('All Regions')}
                className="text-xs text-[#785300] hover:underline font-medium cursor-pointer"
              >
                Show all regions
              </button>
            )}
          </div>

          <div className="space-y-2 max-h-[250px] overflow-y-auto pr-1">
            {activeDetails.length === 0 ? (
              <div className="p-6 rounded-lg bg-[#FAF8F1] border border-[#DDD2B6] text-center space-y-1">
                <p className="text-xs font-medium text-[#3F382E]">
                  No geographic threats recorded in {selectedRegion}
                </p>
                <p className="text-[11px] text-[#6B604C]">
                  Analyzed threats and live alerts will automatically populate regional hotspots here.
                </p>
              </div>
            ) : (
              activeDetails.map((t) => (
                <div
                  key={t.id}
                  className="p-3 rounded-lg bg-[#FAF8F1] border border-[#DDD2B6] space-y-1"
                >
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span
                      className={
                        t.severity === 'Critical'
                          ? 'text-[#B91C1C] font-semibold'
                          : t.severity === 'High'
                            ? 'text-[#C26B00] font-semibold'
                            : 'text-[#785300] font-semibold'
                      }
                    >
                      {t.severity}
                    </span>
                    <span className="font-mono text-[11px] text-[#5C5344]">
                      {t.region} ({t.countryCode}) · {t.dataState}
                    </span>
                  </div>
                  <p className="text-xs text-[#1B1711] font-medium line-clamp-1">{t.title}</p>
                  <p className="font-mono text-[11px] text-[#6B604C]">
                    {t.sourceIp} → {t.targetAsset}
                  </p>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
