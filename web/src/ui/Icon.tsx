import { type ReactNode, useId } from 'react';

const ICONS = {
  copy: (
    <>
      <rect x="9" y="9" width="11" height="11" rx="2" />
      <path d="M5 15V5a1 1 0 0 1 1-1h10" />
    </>
  ),
  check: <path d="m5 12 5 5 9-10" />,
  lock: (
    <>
      <rect x="5" y="11" width="14" height="10" rx="2" />
      <path d="M8 11V7a4 4 0 0 1 8 0v4" />
    </>
  ),
  key: (
    <>
      <circle cx="8" cy="15" r="4" />
      <path d="m10.8 12.2 8.7-8.7M17 6l2.5 2.5M14.5 8.5l2 2" />
    </>
  ),
  search: (
    <>
      <circle cx="11" cy="11" r="6" />
      <path d="m20 20-4.2-4.2" />
    </>
  ),
  plus: <path d="M12 5v14M5 12h14" />,
  eye: (
    <>
      <path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12Z" />
      <circle cx="12" cy="12" r="3" />
    </>
  ),
  eyeOff: (
    <>
      <path d="M3 3l18 18" />
      <path d="M10.6 5.1A9.7 9.7 0 0 1 12 5c6.4 0 10 7 10 7a17 17 0 0 1-3.2 4M6.3 6.4C3.7 8.1 2 12 2 12s3.6 7 10 7a9.6 9.6 0 0 0 4-.9" />
      <path d="M9.9 9.9a3 3 0 0 0 4.2 4.2" />
    </>
  ),
  trash: (
    <>
      <path d="M4 7h16M10 11v6M14 11v6" />
      <path d="M6 7l1 13h10l1-13M9 7V4h6v3" />
    </>
  ),
  restore: (
    <>
      <path d="M4 12a8 8 0 1 0 2.5-5.8" />
      <path d="M4 4v5h5" />
    </>
  ),
  shield: <path d="M12 3 5 6v5c0 4.5 3 8 7 10 4-2 7-5.5 7-10V6l-7-3Z" />,
  server: (
    <>
      <rect x="3" y="4" width="18" height="6" rx="2" />
      <rect x="3" y="14" width="18" height="6" rx="2" />
      <path d="M7 7h.01M7 17h.01" />
    </>
  ),
  info: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 11v5M12 8h.01" />
    </>
  ),
  alert: (
    <>
      <path d="M12 3 2 20h20L12 3Z" />
      <path d="M12 10v4M12 17h.01" />
    </>
  ),
  edit: <path d="M4 20h4L19 9l-4-4L4 16v4ZM13 7l4 4" />,
  note: (
    <>
      <path d="M6 3h9l4 4v14H6V3Z" />
      <path d="M14 3v5h5M9 13h6M9 17h6" />
    </>
  ),
  login: (
    <>
      <circle cx="9" cy="8" r="4" />
      <path d="M3 21v-1a6 6 0 0 1 9-5" />
      <path d="M16 17h5M18.5 14.5 21 17l-2.5 2.5" />
    </>
  ),
  items: (
    <>
      <rect x="4" y="4" width="16" height="16" rx="3" />
      <path d="M8 9h8M8 13h8M8 17h5" />
    </>
  ),
  menu: <path d="M4 6h16M4 12h16M4 18h16" />,
  device: (
    <>
      <rect x="7" y="3" width="10" height="18" rx="2" />
      <path d="M11 18h2" />
    </>
  ),
  user: (
    <>
      <circle cx="12" cy="8" r="4" />
      <path d="M4 21a8 8 0 0 1 16 0" />
    </>
  ),
  users: (
    <>
      <circle cx="9" cy="8" r="3.5" />
      <path d="M2 20a7 7 0 0 1 14 0M16 5a3.5 3.5 0 0 1 0 7M18 20a7 7 0 0 0-3-5.7" />
    </>
  ),
  list: <path d="M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01" />,
  settings: (
    <>
      <circle cx="12" cy="12" r="3" />
      <path d="M12 2v3M12 19v3M4.2 4.2l2.1 2.1M17.7 17.7l2.1 2.1M2 12h3M19 12h3M4.2 19.8l2.1-2.1M17.7 6.3l2.1-2.1" />
    </>
  ),
  logout: (
    <>
      <path d="M10 4H5v16h5M15 8l4 4-4 4M19 12H9" />
    </>
  ),
  back: <path d="M19 12H5M11 6l-6 6 6 6" />,
  send: (
    <>
      <path d="M21 3 10 14" />
      <path d="M21 3 14 21l-4-7-7-4z" />
    </>
  ),
  pulse: <path d="M3 12h4l2-5 4 10 2-5h6" />,
  transfer: <path d="M7 4v13M3 13l4 4 4-4M17 20V7M13 11l4-4 4 4" />,
  building: <path d="M4 21V5a1 1 0 0 1 1-1h9a1 1 0 0 1 1 1v16M15 9h4a1 1 0 0 1 1 1v11M3 21h18M8 8h3M8 12h3M8 16h3" />,
  globe: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18" />
    </>
  ),
  move: <path d="M4 12h14M14 6l6 6-6 6" />,
  signin: <path d="M15 3h4a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-4M10 17l5-5-5-5M15 12H3" />,
  link: <path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1" />,
  mail: (
    <>
      <rect x="3" y="5" width="18" height="14" rx="2" />
      <path d="m3 7 9 6 9-6" />
    </>
  ),
  home: (
    <>
      <path d="M4 11 12 4l8 7v9a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1z" />
      <path d="M10 21v-6h4v6" />
    </>
  ),
  cloudOff: (
    <>
      <path d="M3 3l18 18" />
      <path d="M9 5a6 6 0 0 1 10 4 4 4 0 0 1 2 6M6 8a5 5 0 0 0-1 10h11" />
    </>
  ),
  folder: <path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z" />,
  grid: (
    <>
      <rect x="4" y="4" width="7" height="7" rx="1.5" />
      <rect x="13" y="4" width="7" height="7" rx="1.5" />
      <rect x="4" y="13" width="7" height="7" rx="1.5" />
      <rect x="13" y="13" width="7" height="7" rx="1.5" />
    </>
  ),
  // One icon per kind of item, as the New menu and the sidebar draw them (login, note and SSH
  // key use `login`, `note` and `key` above).
  file: <path d="m21 11-8.5 8.5a5 5 0 0 1-7-7L14 4a3.5 3.5 0 0 1 5 5l-8.5 8.5a2 2 0 0 1-3-3L15 7" />,
  mfa: (
    <>
      <circle cx="12" cy="13" r="8" />
      <path d="M12 9v4l2.5 2.5M9 2h6" />
    </>
  ),
  backupCodes: (
    <>
      <circle cx="12" cy="12" r="9" />
      <circle cx="12" cy="12" r="4" />
      <path d="m5.6 5.6 3.6 3.6M14.8 14.8l3.6 3.6M18.4 5.6l-3.6 3.6M9.2 14.8l-3.6 3.6" />
    </>
  ),
  passkey: (
    <>
      <circle cx="9" cy="8" r="4" />
      <path d="M3 21v-1a6 6 0 0 1 8-5.6" />
      <circle cx="18" cy="14" r="2.5" />
      <path d="M18 16.5V22M18 19.5h2" />
    </>
  ),
  card: (
    <>
      <rect x="3" y="5" width="18" height="14" rx="2" />
      <path d="M3 10h18M7 15h3" />
    </>
  ),
  identity: (
    <>
      <rect x="3" y="4" width="18" height="16" rx="2" />
      <circle cx="9" cy="11" r="2.5" />
      <path d="M5.5 17a3.5 3.5 0 0 1 7 0M15 10h3M15 14h3" />
    </>
  ),
  contact: (
    <>
      <path d="M6 3h12a1 1 0 0 1 1 1v16a1 1 0 0 1-1 1H6V3Z" />
      <circle cx="12.5" cy="10" r="2.5" />
      <path d="M9 16a3.5 3.5 0 0 1 7 0M4 7h2M4 12h2M4 17h2" />
    </>
  ),
  certificate: (
    <>
      <rect x="3" y="4" width="18" height="12" rx="2" />
      <path d="M7 8h10M7 12h4" />
      <circle cx="16" cy="16" r="3" />
      <path d="m14.5 18.5-1 3.5 2.5-1.2 2.5 1.2-1-3.5" />
    </>
  ),
  pgpKey: (
    <>
      <rect x="4" y="11" width="11" height="10" rx="2" />
      <path d="M7 11V8a2.5 2.5 0 0 1 5 0v3" />
      <path d="M9.5 15v2M17 4h4M19 2v4" />
    </>
  ),
  close: <path d="M6 6l12 12M18 6 6 18" />,
  more: (
    <>
      <circle cx="5" cy="12" r="1.2" />
      <circle cx="12" cy="12" r="1.2" />
      <circle cx="19" cy="12" r="1.2" />
    </>
  ),
  download: <path d="M12 4v11M7 11l5 5 5-5M5 20h14" />,
  shieldCheck: (
    <>
      <path d="M12 3 5 6v5c0 4.5 3 8 7 10 4-2 7-5.5 7-10V6l-7-3Z" />
      <path d="m9 12 2 2 4-4" />
    </>
  ),
  shieldOff: (
    <>
      <path d="M12 3 5 6v5c0 4.5 3 8 7 10 4-2 7-5.5 7-10V6l-7-3Z" />
      <path d="M9.5 9.5l5 5M14.5 9.5l-5 5" />
    </>
  ),
  sliders: (
    <>
      <path d="M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12" />
      <circle cx="16" cy="6" r="2" />
      <circle cx="10" cy="12" r="2" />
      <circle cx="18" cy="18" r="2" />
    </>
  ),
  star: <path d="m12 3.5 2.6 5.4 5.9.8-4.3 4.2 1 5.9L12 16.9l-5.2 2.9 1-5.9-4.3-4.2 5.9-.8Z" />,
  fields: (
    <>
      <rect x="3" y="5" width="18" height="5" rx="1.5" />
      <rect x="3" y="14" width="18" height="5" rx="1.5" />
      <path d="M7 7.5h4M7 16.5h7" />
    </>
  ),
} satisfies Record<string, ReactNode>;

export type IconName = keyof typeof ICONS;

export function Icon({ name, className }: { name: IconName; className?: string }) {
  return (
    <svg className={className ? `i ${className}` : 'i'} viewBox="0 0 24 24" aria-hidden="true">
      {ICONS[name]}
    </svg>
  );
}

const WORDMARK_PATH =
  'M99.028 80Q93.954 80 90.987 77.42Q88.02 74.84 88.02 69.164L88.02 18.94L99.028 18.94L99.028 68.046Q99.028 71.486 102.468 71.486L105.822 71.486L105.822 80L99.028 80ZM124.116 81.032Q116.892 81.032 112.506 77.764Q108.12 74.496 108.12 68.476Q108.12 62.542 111.818 59.188Q115.516 55.834 123.084 54.372L138.306 51.362Q138.306 41.558 129.448 41.558Q125.492 41.558 123.17 43.407Q120.848 45.256 120.074 48.696L108.894 48.18Q110.27 40.956 115.602 37Q120.934 33.044 129.448 33.044Q139.252 33.044 144.283 37.989Q149.314 42.934 149.314 52.136L149.314 68.82Q149.314 70.626 149.959 71.314Q150.604 72.002 151.894 72.002L153.356 72.002L153.356 80Q151.894 80.344 149.314 80.344Q145.616 80.344 143.036 78.796Q140.456 77.248 139.768 73.034L139.768 72.948Q138.048 76.56 133.877 78.796Q129.706 81.032 124.116 81.032ZM126.352 73.034Q131.856 73.034 135.081 69.852Q138.306 66.67 138.306 61.424L138.306 58.844L126.438 61.252Q122.74 62.026 121.149 63.531Q119.558 65.036 119.558 67.444Q119.558 73.034 126.352 73.034ZM168.045 80L151.275 34.076L162.885 34.076L174.581 68.906L186.277 34.076L197.887 34.076L181.117 80L168.045 80ZM202.239 80L202.239 34.076L213.247 34.076L213.247 80L202.239 80ZM202.067 27.97L202.067 18.166L213.505 18.166L213.505 27.97L202.067 27.97ZM238.266 81.032Q232.418 81.032 228.161 78.108Q223.904 75.184 221.582 69.809Q219.26 64.434 219.26 57.038Q219.26 49.728 221.625 44.31Q223.99 38.892 228.247 35.968Q232.504 33.044 238.266 33.044Q243.082 33.044 246.737 35.022Q250.392 37 252.284 40.612L252.284 18.94L263.292 18.94L263.292 80L252.8 80L252.542 73.206Q250.65 76.904 246.866 78.968Q243.082 81.032 238.266 81.032ZM241.62 72.088Q246.694 72.088 249.489 68.175Q252.284 64.262 252.284 57.038Q252.284 49.728 249.532 45.858Q246.78 41.988 241.62 41.988Q236.632 41.988 233.665 45.987Q230.698 49.986 230.698 57.038Q230.698 63.918 233.665 68.003Q236.632 72.088 241.62 72.088ZM291.816 81.032Q285.022 81.032 279.905 78.065Q274.788 75.098 271.993 69.723Q269.198 64.348 269.198 57.038Q269.198 49.728 271.993 44.353Q274.788 38.978 279.905 36.011Q285.022 33.044 291.816 33.044Q298.61 33.044 303.684 36.011Q308.758 38.978 311.553 44.353Q314.348 49.728 314.348 57.038Q314.348 64.348 311.553 69.723Q308.758 75.098 303.684 78.065Q298.61 81.032 291.816 81.032ZM291.816 72.088Q297.062 72.088 299.986 68.132Q302.91 64.176 302.91 57.038Q302.91 49.9 299.986 45.944Q297.062 41.988 291.816 41.988Q286.484 41.988 283.56 45.944Q280.636 49.9 280.636 57.038Q280.636 64.176 283.56 68.132Q286.484 72.088 291.816 72.088ZM320.27 80L320.27 34.076L330.59 34.076L330.848 43.02Q332.224 38.376 334.89 36.226Q337.556 34.076 341.856 34.076L346.07 34.076L346.07 43.536L341.77 43.536Q336.524 43.536 333.901 45.901Q331.278 48.266 331.278 53.512L331.278 80L320.27 80Z';
const WORDMARK_STOPS: Record<'dark' | 'light', Array<[number, string]>> = {
  dark: [
    [0, '#FAFBFD'],
    [0.28, '#DCE1E8'],
    [0.48, '#A4ACB8'],
    [0.52, '#5D6673'],
    [0.58, '#8F98A4'],
    [0.78, '#D3D8DF'],
    [0.92, '#EEF1F4'],
    [1, '#A9B0BA'],
  ],
  light: [
    [0, '#5A606A'],
    [0.45, '#3A3F47'],
    [0.5, '#16191D'],
    [0.58, '#2C3036'],
    [0.85, '#4A5059'],
    [1, '#2A2E34'],
  ],
};
const WORDMARK_KEY = { dark: '#5AA9FF', light: '#1F6FD1' };

/** The Klavidor wordmark: the keyhole K joined to "lavidor". Both theme variants are drawn and CSS
 * (`.wordmark` in components.css) shows the one for the active theme. */
export function Wordmark({ height = 28 }: { height?: number }) {
  const uid = useId().replace(/[^A-Za-z0-9_-]/g, '');
  return (
    <span className="wordmark" role="img" aria-label="Klavidor">
      {(['dark', 'light'] as const).map((variant) => {
        const gradient = `kl-wm-${variant}${uid}`;
        return (
          <svg
            key={variant}
            className={`wm-${variant}`}
            height={height}
            width={(height * 331) / 76}
            viewBox="18 12 331 76"
            aria-hidden="true"
          >
            <defs>
              <linearGradient id={gradient} gradientUnits="userSpaceOnUse" x1="0" y1="18" x2="0" y2="82">
                {WORDMARK_STOPS[variant].map(([offset, color]) => (
                  <stop key={offset} offset={offset} stopColor={color} />
                ))}
              </linearGradient>
            </defs>
            <g transform="translate(-2 0)">
              <path
                fill={WORDMARK_KEY[variant]}
                fillRule="evenodd"
                d="M28 20h9a4 4 0 0 1 4 4v52a4 4 0 0 1-4 4h-9a4 4 0 0 1-4-4V24a4 4 0 0 1 4-4zM29.2 57H35.8L34.836 48.963A4.6 4.6 0 1 0 30.164 48.963Z"
              />
              <path
                d="M72 26L48 50l24 24"
                fill="none"
                stroke={WORDMARK_KEY[variant]}
                strokeWidth="16"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </g>
            <path fill={`url(#${gradient})`} d={WORDMARK_PATH} />
          </svg>
        );
      })}
    </span>
  );
}
