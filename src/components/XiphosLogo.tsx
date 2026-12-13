import React from 'react';
import { motion } from 'motion/react';

interface XiphosLogoProps {
  size?: 'sm' | 'md' | 'lg';
  showWordmark?: boolean;
  showTagline?: boolean;
  inverted?: boolean;
}

export const XiphosLogo: React.FC<XiphosLogoProps> = ({
  size = 'md',
  showWordmark = true,
  showTagline = false,
  inverted = false,
}) => {
  const iconDims = size === 'sm' ? 'w-7 h-7' : size === 'lg' ? 'w-12 h-12' : 'w-8 h-8';
  const titleSize = size === 'sm' ? 'text-base' : size === 'lg' ? 'text-2xl' : 'text-lg';

  return (
    <div className="inline-flex items-center gap-2.5 shrink-0 select-none">
      <motion.svg
        whileHover={{ scale: 1.05 }}
        transition={{ duration: 0.18, ease: [0.16, 1, 0.3, 1] }}
        viewBox="0 0 40 40"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        className={`${iconDims} shrink-0`}
        aria-hidden="true"
      >
        {/* Outer Angular Hoplite Bastion Shield */}
        <path
          d="M20 2.5L34.5 8.2V19.6C34.5 28.2 28.2 35.1 20 37.8C11.8 35.1 5.5 28.2 5.5 19.6V8.2L20 2.5Z"
          fill={inverted ? '#1B1610' : '#FAF8F1'}
          stroke="#B8860B"
          strokeWidth="1.9"
        />
        {/* Inner Burnished Dark-Yellow Facet */}
        <path
          d="M20 6.2L31 10.6V19.4C31 26 26 31.4 20 33.7C14 31.4 9 26 9 19.4V10.6L20 6.2Z"
          fill="url(#xiphos_dark_gold_shield)"
        />
        {/* Stylized Xiphos Double-Edged Spartan Blade */}
        <path
          d="M20 8.8L22.8 17.4L20 30.2L17.2 17.4L20 8.8Z"
          fill="#1B1711"
        />
        {/* Burnished Crossguard */}
        <path
          d="M13.5 19.2H26.5"
          stroke="#785300"
          strokeWidth="2.2"
          strokeLinecap="round"
        />
        {/* Center Luminous Spine */}
        <path
          d="M20 10.6V28.6"
          stroke="#E5B53B"
          strokeWidth="1.1"
        />
        <defs>
          <linearGradient id="xiphos_dark_gold_shield" x1="20" y1="6.2" x2="20" y2="33.7" gradientUnits="userSpaceOnUse">
            <stop stopColor="#D69E14" stopOpacity="0.88" />
            <stop offset="1" stopColor="#8F6400" stopOpacity="0.48" />
          </linearGradient>
        </defs>
      </motion.svg>
      {showWordmark && (
        <div className="flex flex-col leading-none">
          <span
            className={`font-display font-bold tracking-[0.14em] whitespace-nowrap ${titleSize} ${
              inverted ? 'text-[#FAF8F1]' : 'text-[#1B1711]'
            }`}
          >
            XIPHOS
          </span>
          {showTagline && (
            <span
              className={`text-[11px] tracking-wide mt-1 whitespace-nowrap ${
                inverted ? 'text-[#D6C8A5]' : 'text-[#5C5344]'
              }`}
            >
              Intelligence Against Digital Threats.
            </span>
          )}
        </div>
      )}
    </div>
  );
};
