import { html } from "../../lib/html.js";

// Simple 24px stroke icons drawn for PathHunt. Decorative by default:
// pair them with visible text, or pass a label for icon-only use.
const paths = {
  menu: html`<path d="M4 6h16M4 12h16M4 18h16" />`,
  sliders: html`<path d="M4 7h4m4 0h8M4 17h8m4 0h4" /><circle
      cx="10"
      cy="7"
      r="2"
    /><circle cx="14" cy="17" r="2" />`,
  flag: html`<path d="M5 21V4" /><path d="M5 4h12l-2.5 4L17 12H5" />`,
  "flag-filled": html`<path d="M5 21V4" /><path
      class="icon-fill"
      d="M5 4h12l-2.5 4L17 12H5z"
    />`,
  lock: html`<rect x="5" y="11" width="14" height="10" rx="2" /><path
      d="M8 11V8a4 4 0 0 1 8 0v3"
    />`,
  circle: html`<circle cx="12" cy="12" r="7.5" />`,
  check: html`<path d="M5 12.5l4.5 4.5L19 7.5" />`,
  "chevron-right": html`<path d="M9 6l6 6-6 6" />`,
  "arrow-left": html`<path d="M19 12H5" /><path d="M11 6l-6 6 6 6" />`,
  "arrow-right": html`<path d="M5 12h14" /><path d="M13 6l6 6-6 6" />`,
  external: html`<path d="M14 5h5v5" /><path d="M19 5l-8 8" /><path
      d="M18 14v4a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h4"
    />`,
  copy: html`<rect x="9" y="9" width="11" height="11" rx="2" /><path
      d="M15 9V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v7a2 2 0 0 0 2 2h3"
    />`,
  sun: html`<circle cx="12" cy="12" r="4" /><path
      d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"
    />`,
  moon: html`<path d="M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z" />`,
  monitor: html`<rect x="3" y="4" width="18" height="12" rx="2" /><path
      d="M8 20h8M12 16v4"
    />`,
  bolt: html`<path d="M13 3L5 14h6l-1 7 8-11h-6z" />`,
  trophy: html`<path d="M8 4h8v5a4 4 0 0 1-8 0z" /><path
      d="M8 6H5a3 3 0 0 0 3 4M16 6h3a3 3 0 0 1-3 4M12 13v4M8 20h8"
    />`,
  compass: html`<circle cx="12" cy="12" r="9" /><path
      d="M15.5 8.5l-2 5-5 2 2-5z"
    />`,
  bulb: html`<path d="M9 18h6M10 21h4" /><path
      d="M12 3a6 6 0 0 0-3.5 10.9c.6.5 1 1.2 1 2V16h5v-.1c0-.8.4-1.5 1-2A6 6 0 0 0 12 3z"
    />`,
  code: html`<path d="M8 8l-4 4 4 4M16 8l4 4-4 4M13.5 5l-3 14" />`,
  activity: html`<path d="M3 12h4l3-8 4 16 3-8h4" />`,
  shield: html`<path d="M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6z" />`,
  map: html`<path d="M9 4L3 6v14l6-2 6 2 6-2V4l-6 2z" /><path
      d="M9 4v14M15 6v14"
    />`,
  target: html`<circle cx="12" cy="12" r="9" /><circle
      cx="12"
      cy="12"
      r="5"
    /><circle cx="12" cy="12" r="1" />`,
  key: html`<circle cx="8" cy="15" r="4" /><path
      d="M11 12l9-9M17 6l3 3M15 8l2 2"
    />`,
  user: html`<circle cx="12" cy="8" r="4" /><path d="M4 21a8 8 0 0 1 16 0" />`,
  logout: html`<path d="M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3" /><path
      d="M10 17l-5-5 5-5M5 12h11"
    />`,
  rotate: html`<path d="M4 12a8 8 0 1 0 2.4-5.7L4 8.5" /><path
      d="M4 4v4.5h4.5"
    />`,
  alert: html`<path d="M12 4L2.5 20h19z" /><path d="M12 10v4.5M12 17.5v.01" />`,
  search: html`<circle cx="11" cy="11" r="6.5" /><path d="M16 16l4.5 4.5" />`,
  folder: html`<path
    d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"
  />`,
  sparkles: html`<path
      d="M12 3l1.8 4.7 4.7 1.8-4.7 1.8L12 16l-1.8-4.7L5.5 9.5l4.7-1.8z"
    /><path d="M19 15l.8 2 2 .8-2 .8-.8 2-.8-2-2-.8 2-.8z" />`,
  terminal: html`<rect x="3" y="4" width="18" height="16" rx="2.5" /><path
      d="M7 9.5l3 2.5-3 2.5M12.5 15H17"
    />`,
  layers: html`<path d="M12 3l9 5-9 5-9-5z" /><path d="M3 12.5l9 5 9-5" /><path
      d="M3 17l9 5 9-5"
    />`,
  eye: html`<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z" /><circle
      cx="12"
      cy="12"
      r="3"
    />`,
  globe: html`<circle cx="12" cy="12" r="9" /><path d="M3 12h18" /><path
      d="M12 3a14 14 0 0 1 0 18a14 14 0 0 1 0-18"
    />`,
  braces: html`<path
      d="M8 4H7a2 2 0 0 0-2 2v4l-2 2 2 2v4a2 2 0 0 0 2 2h1"
    /><path d="M16 4h1a2 2 0 0 1 2 2v4l2 2-2 2v4a2 2 0 0 1-2 2h-1" />`,
  puzzle: html`<rect x="4" y="4" width="7" height="7" rx="1.5" /><rect
      x="13"
      y="4"
      width="7"
      height="7"
      rx="1.5"
    /><rect x="4" y="13" width="7" height="7" rx="1.5" /><path
      d="M16.5 13v7M13 16.5h7"
    />`,
  route: html`<circle cx="6" cy="19" r="2.5" /><circle
      cx="18"
      cy="5"
      r="2.5"
    /><path d="M8.5 19H16a3.5 3.5 0 0 0 0-7H8a3.5 3.5 0 0 1 0-7h7.5" />`,
  cookie: html`<path
      d="M12 3a9 9 0 1 0 9 9 4 4 0 0 1-4-4 4 4 0 0 1-5-5z"
    /><path d="M8.5 11.5v.01M12 15.5v.01M15.5 14.5v.01M8 16v.01" />`,
  play: html`<path d="M7 4.5v15l12-7.5z" />`,
};

// Icon used for each challenge category.
export const categoryIcon = {
  "Page inspection": "eye",
  Encoding: "braces",
  Discovery: "route",
  HTTP: "globe",
  "Trust boundaries": "shield",
  Synthesis: "puzzle",
};

export function icon(name, { label = "", className = "" } = {}) {
  const body = paths[name];
  if (!body) throw new Error(`Unknown icon: ${name}`);
  const a11y = label
    ? html`role="img" aria-label="${label}"`
    : html`aria-hidden="true" focusable="false"`;
  return html`<svg
    class="icon ${className}"
    viewBox="0 0 24 24"
    width="24"
    height="24"
    fill="none"
    stroke="currentColor"
    stroke-width="1.8"
    stroke-linecap="round"
    stroke-linejoin="round"
    ${a11y}
  >
    ${body}
  </svg>`;
}

// The PathHunt mark: a flag planted inside a rounded tile.
// Solid accent tile with a planted flag.
export const logoMark = () =>
  html`<span class="logo-mark" aria-hidden="true"
    ><svg viewBox="0 0 32 32" width="32" height="32">
      <rect width="32" height="32" rx="9" class="logo-tile" />
      <path d="M11 24V8" class="logo-pole" />
      <path d="M11.5 8.5h10l-2.2 3.5 2.2 3.5h-10z" class="logo-cloth" /></svg
  ></span>`;
