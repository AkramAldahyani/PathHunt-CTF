import { html } from "../../lib/html.js";
import { challenges, isUnlocked, surveyRank } from "../challenges.js";
import {
  layout,
  csrfField,
  flagMark,
  centeredCard,
  timeTag,
  avatar,
} from "./layout.js";
import { icon, logoMark, categoryIcon } from "./icons.js";

const pad = (id) => String(id).padStart(2, "0");
const totalPoints = challenges.reduce((sum, c) => sum + c.points, 0);
const fmt = (n) => Number(n).toLocaleString("en-US");
const LEVELS = { Beginner: 1, Intermediate: 2, Advanced: 3 };

// Difficulty as three bars plus its name.
const level = (difficulty) => {
  const n = LEVELS[difficulty] || 2;
  return html`<span class="level level-${n}"
    ><span class="level-bars" aria-hidden="true"><i></i><i></i><i></i></span
    >${difficulty}</span
  >`;
};
const categoryChip = (category) =>
  html`<span class="chip"
    >${icon(categoryIcon[category] || "target")}${category}</span
  >`;

/* ---------------------------------------------------------------- Landing */

// The web, exploded into the layers a player learns to read.
function layerStack() {
  return html`<div class="stage" aria-hidden="true">
    <div class="layer-stack">
      <div class="layer layer-5">
        <div class="layer-row">
          <span class="layer-tag">${icon("activity")}Network</span
          ><span class="layer-code"><b>GET</b> /api/status <em>200</em></span>
        </div>
        <span class="beacon">${icon("flag-filled")}</span>
      </div>
      <div class="layer layer-4">
        <div class="layer-row">
          <span class="layer-tag">${icon("cookie")}Cookies</span
          ><span class="layer-code">session=<em>guest</em>; path=/</span>
        </div>
      </div>
      <div class="layer layer-3">
        <div class="layer-row">
          <span class="layer-tag">${icon("globe")}Headers</span
          ><span class="layer-code">x-debug: <mark>░░░░░░░░</mark></span>
        </div>
      </div>
      <div class="layer layer-2">
        <div class="layer-row">
          <span class="layer-tag">${icon("code")}Source</span
          ><span class="layer-code"
            ><mark>&lt;!-- left behind --&gt;</mark></span
          >
        </div>
      </div>
      <div class="layer layer-1">
        <span class="layer-tag">${icon("eye")}Rendered page</span>
        <div class="mock-page">
          <i class="mp-nav"></i><i class="mp-title"></i><i class="mp-line"></i
          ><i class="mp-line short"></i><i class="mp-btn"></i>
        </div>
      </div>
    </div>
  </div>`;
}

const skills = [
  {
    category: "Page inspection",
    span: "wide",
    text: "What the browser received is more than what it drew. Read the document behind the page.",
    visual: html`<div class="tile-code">
      <span>&lt;section class="hero"&gt;</span
      ><span>&nbsp;&nbsp;&lt;h1&gt;Welcome&lt;/h1&gt;</span
      ><mark>&nbsp;&nbsp;&lt;!-- left behind --&gt;</mark
      ><span>&lt;/section&gt;</span>
    </div>`,
  },
  {
    category: "Encoding",
    span: "narrow",
    text: "Encoded is not hidden. Learn to reverse common transformations.",
    visual: html`<div class="tile-code tile-center">
      <span>aGVsbG8gaHVudGVy</span
      ><span class="tile-arrow">${icon("arrow-right")}</span
      ><mark>hello hunter</mark>
    </div>`,
  },
  {
    category: "Discovery",
    span: "narrow",
    text: "Find the paths nobody linked to, from crawler hints to careful guesses.",
    visual: html`<div class="tile-code">
      <span>/</span><span>├─ about</span><mark>├─ ░░░░░░░</mark
      ><span>└─ ░░░░░</span>
    </div>`,
  },
  {
    category: "HTTP",
    span: "wide",
    text: "Response headers and background requests carry their own story. Learn to follow it.",
    visual: html`<div class="tile-code">
      <span>HTTP/1.1 200 OK</span><span>content-type: application/json</span
      ><mark>x-internal-note: ░░░░░░░░░░</mark
      ><span>cache-control: no-store</span>
    </div>`,
  },
  {
    category: "Trust boundaries",
    span: "half",
    text: "Anything the browser controls, the visitor can change. See why that matters.",
    visual: html`<div class="tile-code">
      <span>if (client.says("admin")) {</span
      ><mark>&nbsp;&nbsp;grant() // trusted the client</mark><span>}</span>
    </div>`,
  },
  {
    category: "Synthesis",
    span: "half",
    text: "Combine every technique to rebuild a flag scattered across a page.",
    visual: html`<div class="tile-frags">
      <span>frag 1</span><span>frag 2</span><span>frag 3</span
      ><span class="tile-arrow">${icon("arrow-right")}</span
      ><mark>flag{…}</mark>
    </div>`,
  },
];

export function landing(context) {
  const signedIn = Boolean(context?.user);
  const count = (category) =>
    challenges.filter((c) => c.category === category).length;
  return layout(
    "Learn web security by looking closer",
    html`<section class="hero">
        <div class="container hero-inner">
          <p class="announce">
            <span class="announce-dot" aria-hidden="true"></span
            >${challenges.length} hands-on web security challenges
          </p>
          <h1 class="display">There’s more beneath the page</h1>
          <p class="hero-sub">
            Read the source, follow the requests and question what the browser
            trusts. PathHunt turns your developer tools into a way of seeing the
            web.
          </p>
          <div class="actions actions-center">
            ${signedIn
              ? html`<a class="button button-accent button-lg" href="/dashboard"
                  >Continue hunting${icon("arrow-right")}</a
                >`
              : html`<a class="button button-accent button-lg" href="/register"
                    >Start hunting${icon("arrow-right")}</a
                  ><a class="button button-ghost button-lg" href="/login"
                    >Sign in</a
                  >`}
          </div>
        </div>
        ${layerStack()}
      </section>

      <section class="container section">
        <div class="section-head">
          <h2>Six skills, one habit: look closer</h2>
          <p>
            Every challenge trains a reflex that real security reviews depend
            on.
          </p>
        </div>
        <div class="bento">
          ${skills.map(
            (s) =>
              html`<article class="glass tile tile-${s.span}">
                <div class="tile-head">
                  <span class="tile-icon"
                    >${icon(categoryIcon[s.category])}</span
                  >
                  <span class="tile-count"
                    >${count(s.category)}
                    ${count(s.category) === 1
                      ? "challenge"
                      : "challenges"}</span
                  >
                </div>
                <h3>${s.category}</h3>
                <p>${s.text}</p>
                <div class="tile-visual" aria-hidden="true">${s.visual}</div>
              </article>`,
          )}
        </div>
      </section>

      <section class="container section">
        <div class="section-head">
          <h2>Ten challenges, one path</h2>
          <p>
            Start by reading source. Finish by reassembling a flag scattered
            across a page. ${fmt(totalPoints)} points along the way.
          </p>
        </div>
        <ol class="route-preview">
          ${challenges.map(
            (c) =>
              html`<li
                class="glass route-stop level-tone-${LEVELS[c.difficulty] || 2}"
              >
                <span class="route-num">${pad(c.id)}</span>
                <span class="route-title">${c.title}</span>
                <span class="route-meta">${c.category}<b>${c.points}</b></span>
              </li>`,
          )}
        </ol>
      </section>

      <section class="container section">
        <div class="glow-card cta">
          <h2>Your first flag is one view-source away</h2>
          <p>
            Create an account, open challenge 01, and start reading what the
            page didn’t show you.
          </p>
          <div class="actions actions-center">
            <a
              class="button button-lg"
              href="${signedIn ? "/dashboard" : "/register"}"
              >${signedIn ? "Open your dashboard" : "Create a free account"}</a
            >
          </div>
        </div>
      </section>`,
    { ...context, active: "home", tone: "hero" },
  );
}

/* ------------------------------------------------------------------- Auth */

export function authPage(
  kind,
  session,
  error = "",
  username = "",
  { closed = false } = {},
) {
  const register = kind === "register";
  return layout(
    register ? "Sign up" : "Sign in",
    html`<section class="container page auth">
      <aside class="glass auth-aside" aria-hidden="true">
        <p class="announce"><span class="announce-dot"></span>PathHunt</p>
        <h2>Every page has a source. Learn to read it.</h2>
        <ul class="auth-points">
          <li>
            ${icon("eye")}<span
              >Ten guided challenges, beginner to advanced</span
            >
          </li>
          <li>
            ${icon("terminal")}<span
              >Only your browser and its developer tools</span
            >
          </li>
          <li>
            ${icon("trophy")}<span
              >Live scoreboard and a site map that fills in</span
            >
          </li>
        </ul>
        <div class="toast-mock">
          ${flagMark()}
          <div>
            <strong>Flag captured</strong><span>HTML source, +100 pts</span>
          </div>
        </div>
      </aside>
      <div class="glass auth-card">
        <div class="auth-head">
          ${logoMark()}
          <h1 class="h2">
            ${register ? "Create your account" : "Welcome back"}
          </h1>
          <p class="muted">
            ${register
              ? "Save your captured flags and see how you compare."
              : "Sign in to continue where you left off."}
          </p>
        </div>
        ${closed
          ? html`<p class="notice" role="status">
                ${icon("lock")}<span
                  >Registration is closed for this competition. If you already
                  have an account, sign in instead.</span
                >
              </p>
              <a
                class="button button-accent button-block button-lg"
                href="/login"
                >Sign in</a
              >`
          : html`<form method="post" action="/${kind}" class="form-stack">
              ${csrfField(session)}
              ${error
                ? html`<p class="notice is-error" role="alert" id="auth-error">
                    ${icon("alert")}<span>${error}</span>
                  </p>`
                : ""}
              <div class="field">
                <label for="username">Username</label>
                <input
                  class="input"
                  id="username"
                  name="username"
                  autocomplete="username"
                  value="${username}"
                  required
                  minlength="3"
                  maxlength="24"
                  pattern="[a-zA-Z0-9_-]+"
                  aria-describedby="username-help${error ? " auth-error" : ""}"
                />
                <p class="help" id="username-help">
                  3 to 24 letters, numbers, underscores or hyphens.
                </p>
              </div>
              <div class="field">
                <label for="password">Password</label>
                <input
                  class="input"
                  id="password"
                  name="password"
                  type="password"
                  autocomplete="${register
                    ? "new-password"
                    : "current-password"}"
                  required
                  minlength="8"
                  maxlength="1024"
                  aria-describedby="password-help"
                />
                <p class="help" id="password-help">At least 8 characters.</p>
              </div>
              <button
                class="button button-accent button-block button-lg"
                type="submit"
              >
                ${register ? "Create account" : "Sign in"}
              </button>
            </form>`}
        <p class="auth-switch">
          ${register
            ? html`Already have an account? <a href="/login">Sign in</a>`
            : html`New to PathHunt? <a href="/register">Create an account</a>`}
        </p>
      </div>
    </section>`,
    { active: kind },
  );
}

/* -------------------------------------------------------------- Dashboard */

function progressRing(captured, total) {
  const r = 54;
  const c = 2 * Math.PI * r;
  const filled = total ? (captured / total) * c : 0;
  return html`<div class="ring">
    <svg viewBox="0 0 132 132" width="132" height="132" aria-hidden="true">
      <circle class="ring-track" cx="66" cy="66" r="${r}" />
      ${captured
        ? html`<circle
            class="ring-fill"
            cx="66"
            cy="66"
            r="${r}"
            stroke-dasharray="${filled.toFixed(2)} ${c.toFixed(2)}"
            transform="rotate(-90 66 66)"
          />`
        : ""}
    </svg>
    <div class="ring-label">
      <strong>${captured}</strong><span>of ${total} flags</span>
    </div>
  </div>`;
}

function pathTimeline(state, config, next, waiting = false) {
  return html`<ol class="path">
    ${challenges.map((c) => {
      const unlocked =
        !waiting && isUnlocked(c, state.solves, config.unlockMode);
      const solved = state.solves.has(c.id);
      const current = !waiting && next && next.id === c.id;
      const stateClass = solved
        ? "is-captured"
        : current
          ? "is-current"
          : unlocked
            ? "is-open"
            : "is-locked";
      const node = solved
        ? html`${flagMark()}<span class="sr-only">Captured</span>`
        : unlocked
          ? html`<span class="node-num" aria-hidden="true">${pad(c.id)}</span
              ><span class="sr-only"
                >${current ? "Up next" : "Not captured"}</span
              >`
          : html`${icon("lock")}<span class="sr-only">Locked</span>`;
      const body = html`<span class="step-main">
          <span class="step-title">${c.title}</span>
          <span class="step-meta"
            >${unlocked
              ? html`${icon(
                  categoryIcon[c.category] || "target",
                )}${c.category}${level(c.difficulty)}`
              : waiting
                ? "Opens when the competition starts"
                : "Capture the previous flag to unlock"}</span
          >
        </span>
        <span class="step-points">${c.points}<small> pts</small></span>`;
      return html`<li class="path-step ${stateClass}">
        <span class="path-node">${node}</span>
        ${unlocked
          ? html`<a class="step-card" href="/challenges/${c.id}"
              >${body}${icon("chevron-right", { className: "step-chevron" })}</a
            >`
          : html`<div class="step-card">${body}</div>`}
      </li>`;
    })}
  </ol>`;
}

function siteMap(state, planted) {
  const found = challenges.filter((c) => state.solves.has(c.id)).length;
  return html`<section class="terminal" aria-labelledby="map-title">
    <div class="terminal-bar">
      <span class="terminal-dots" aria-hidden="true"
        ><i></i><i></i><i></i
      ></span>
      <h2 id="map-title">Site map</h2>
      <span class="terminal-meta">${found}/${challenges.length} mapped</span>
    </div>
    <ul class="tree">
      <li class="tree-root">
        ${icon("folder")}<span>practice-site</span><code>/</code>
      </li>
      ${challenges.map((c, i) => {
        const last = i === challenges.length - 1;
        const branch = last ? "└─" : "├─";
        return state.solves.has(c.id)
          ? html`<li class="tree-node is-found">
              <span class="branch" aria-hidden="true">${branch}</span>
              <div class="tree-body">
                <span class="tree-title"
                  >${flagMark(planted === c.id)}<a href="/challenges/${c.id}"
                    >${c.title}</a
                  ></span
                >
                <ul class="node-paths">
                  ${c.nodes.map((node) => html`<li><code>${node}</code></li>`)}
                </ul>
              </div>
            </li>`
          : html`<li class="tree-node is-fog">
              <span class="branch" aria-hidden="true">${branch}</span>
              <span class="redacted w-${(i % 4) + 1}" aria-hidden="true"></span
              ><span class="sr-only">Unexplored path ${pad(c.id)}</span>
            </li>`;
      })}
    </ul>
  </section>`;
}

// Competition status line for the dashboard; empty when no window is set.
function competitionNotice(context) {
  const s = context.settings;
  if (!s) return "";
  if (context.phase === "upcoming")
    return html`<div class="notice notice-phase" role="status">
      ${icon("compass")}<span
        ><strong>The competition hasn’t started.</strong> Challenges open
        ${timeTag(s.startsAt)}.${context.user.is_admin
          ? " You’re an admin, so you can open them now to test."
          : ""}</span
      >
    </div>`;
  if (context.phase === "live" && s.endsAt)
    return html`<div class="notice notice-phase" role="status">
      ${icon("activity")}<span
        ><strong>The competition is live.</strong> Flags close
        ${timeTag(s.endsAt)}.</span
      >
    </div>`;
  if (context.phase === "ended")
    return html`<div class="notice notice-phase" role="status">
      ${icon("trophy")}<span
        ><strong>The competition has ended.</strong> Flags and hints are closed.
        <a href="/scoreboard">See the final scoreboard</a>.</span
      >
    </div>`;
  return "";
}

export function dashboard(context, state, config, position, planted = "") {
  const waiting = context.phase === "upcoming" && !context.user.is_admin;
  const next = challenges.find((c) => !state.solves.has(c.id));
  const captured = state.solves.size;
  const total = challenges.length;
  const earned = challenges
    .filter((c) => state.solves.has(c.id))
    .reduce((sum, c) => sum + c.points, 0);
  return layout(
    "Dashboard",
    html`<section class="container page">
      <header class="page-header">
        <div>
          <h1>
            ${captured ? "Welcome back" : "Welcome"}, ${context.user.username}
          </h1>
          <p class="muted">
            ${!next
              ? "Every flag captured. The whole site map is yours."
              : captured
                ? `${captured} of ${total} flags captured. Keep going.`
                : "Your path starts with a single view-source."}
          </p>
        </div>
      </header>
      ${competitionNotice(context)}
      ${!next
        ? html`<div class="notice is-success" role="status">
            ${icon("trophy")}<span
              ><strong>Survey complete.</strong> You captured ${captured} of
              ${total} flags and mapped every core path.</span
            >
          </div>`
        : ""}
      <div class="overview">
        <section class="glass progress-card" aria-label="Progress">
          ${progressRing(captured, total)}
          <dl class="overview-stats">
            <div>
              <dt>${icon("bolt")}Score</dt>
              <dd>${fmt(state.score)}<small> pts</small></dd>
            </div>
            <div>
              <dt>${icon("trophy")}Scoreboard</dt>
              <dd>
                ${position
                  ? `#${position}`
                  : html`<span
                      class="dd-text"
                      title="Admins and suspended players aren’t ranked"
                      >Unranked</span
                    >`}
              </dd>
            </div>
            <div>
              <dt>${icon("compass")}Rank</dt>
              <dd class="dd-text">${surveyRank(captured)}</dd>
            </div>
            <div>
              <dt>${icon("sparkles")}Still to earn</dt>
              <dd>${fmt(totalPoints - earned)}<small> pts</small></dd>
            </div>
          </dl>
        </section>
        ${waiting
          ? html`<section
              class="glow-card next-card"
              aria-labelledby="next-title"
            >
              <div class="next-top">
                <span class="next-label"
                  ><span class="pulse-dot" aria-hidden="true"></span>Starting
                  soon</span
                >
              </div>
              <h2 class="h3" id="next-title">
                The challenges open ${timeTag(context.settings.startsAt)}
              </h2>
              <p class="next-brief">
                Get your browser’s developer tools ready. Challenge
                ${pad(challenges[0].id)} unlocks first.
              </p>
              <div class="next-foot">
                <a class="button button-ghost" href="/scoreboard"
                  >View scoreboard</a
                >
              </div>
            </section>`
          : next
            ? html`<section
                class="glow-card next-card"
                aria-labelledby="next-title"
              >
                <div class="next-top">
                  <span class="next-label"
                    ><span class="pulse-dot" aria-hidden="true"></span>Up
                    next</span
                  >
                  <span class="next-num" aria-hidden="true"
                    >${pad(next.id)}</span
                  >
                </div>
                <h2 class="h3" id="next-title">${next.title}</h2>
                <p class="next-brief">${next.briefing}</p>
                <div class="next-foot">
                  <span class="chip-row"
                    >${categoryChip(next.category)}<span class="chip"
                      >${level(next.difficulty)}</span
                    ><span class="chip">${next.points} pts</span></span
                  >
                  <a class="button button-accent" href="/challenges/${next.id}"
                    >Open challenge ${pad(next.id)}${icon("arrow-right")}</a
                  >
                </div>
              </section>`
            : html`<section class="glow-card next-card">
                <div class="next-top">
                  <span class="next-label">All paths mapped</span>
                </div>
                <h2 class="h3">See where you finished</h2>
                <p class="next-brief">
                  Compare your run with every other player.
                </p>
                <div class="next-foot">
                  <a class="button button-accent" href="/scoreboard"
                    >View scoreboard${icon("arrow-right")}</a
                  >
                </div>
              </section>`}
      </div>
      <div class="dash-grid">
        <section class="path-section" aria-labelledby="path-title">
          <div class="section-row">
            <h2 class="h4" id="path-title">Your path</h2>
            <p class="muted small">
              ${config.unlockMode === "sequential"
                ? "Capture a flag to unlock the next challenge."
                : "Explore in any order."}
            </p>
          </div>
          ${pathTimeline(state, config, next, waiting)}
        </section>
        <aside class="dash-side">${siteMap(state, planted)}</aside>
      </div>
    </section>`,
    { ...context, active: "dashboard" },
  );
}

/* -------------------------------------------------------------- Challenge */

// Shown in place of the flag form once a challenge is captured. app.js
// builds the same markup after a live capture (captureSummary there).
const captureSummary = (capture) =>
  html`<dl class="capture-summary" data-capture-summary>
    <div>
      <dt>Points earned</dt>
      <dd>+${fmt(capture.points_awarded)}<small> pts</small></dd>
    </div>
    <div>
      <dt>Captured</dt>
      <dd class="dd-text">${timeTag(capture.solved_at)}</dd>
    </div>
  </dl>`;

const hintCostNote = (hint) =>
  `This takes ${hint.cost} points off your score, once. It applies even if you already captured this flag, and your score can go below zero.`;

// Confirmation for a hint purchase that keeps the player on the challenge.
// Closed dialogs never render, so without JavaScript the trigger form opens
// the confirmation page (hintConfirm) instead.
function hintDialog(context, c, hint, i) {
  const id = `hint-dialog-${i + 1}`;
  return html`<dialog
    class="hint-dialog"
    id="${id}"
    aria-labelledby="${id}-title"
    aria-describedby="${id}-note"
  >
    <div class="hint-dialog-body">
      <span class="card-icon">${icon("bulb")}</span>
      <p class="muted small">${c.title}</p>
      <h2 class="h3" id="${id}-title">Reveal hint ${i + 1}?</h2>
      <p class="muted" id="${id}-note">${hintCostNote(hint)}</p>
      <div class="actions">
        <form method="post" action="/challenges/${c.id}/hints/${i}">
          ${csrfField(context.session)}<input
            type="hidden"
            name="confirm"
            value="yes"
          />
          <button class="button button-accent" type="submit">
            Reveal hint (−${hint.cost} pts)
          </button>
        </form>
        <form method="dialog">
          <button class="button button-ghost" type="submit" autofocus>
            Keep investigating
          </button>
        </form>
      </div>
    </div>
  </dialog>`;
}

export function challengePage(
  context,
  c,
  state,
  config,
  message = "",
  error = false,
  planted = false,
) {
  const solved = state.solves.has(c.id);
  const capture = state.captures?.get(c.id);
  const hints = c.hints.map((hint, i) => ({
    hint,
    i,
    open: state.hints.some(
      (row) => row.challenge_id === c.id && row.hint_index === i,
    ),
  }));
  const url = new URL(c.path, config.challengeUrl).href;
  const result = html`<p
    data-submit-result
    class="result${message ? (error ? " is-error" : " is-success") : ""}"
    role="status"
    aria-live="polite"
  >
    ${message}
  </p>`;
  const flagForm = html`<form
    class="form-stack"
    method="post"
    action="/challenges/${c.id}/submit"
    data-flag-form
  >
    ${csrfField(context.session)}
    <div class="field">
      <label for="flag" class="sr-only">Flag</label>
      <div class="prompt">
        <span class="prompt-sign" aria-hidden="true">›</span
        ><input
          class="input input-mono"
          id="flag"
          name="flag"
          placeholder="flag{…}"
          autocomplete="off"
          autocapitalize="off"
          spellcheck="false"
          required
          maxlength="512"
        />
      </div>
    </div>
    <button class="button button-accent button-block" type="submit">
      Submit flag
    </button>
  </form>`;
  return layout(
    c.title,
    html`<section class="container page">
      <nav class="breadcrumb" aria-label="Breadcrumb">
        <a href="/dashboard">${icon("arrow-left")}Dashboard</a
        ><span aria-hidden="true">/</span><span>Challenge ${pad(c.id)}</span>
      </nav>
      <header class="challenge-head">
        <span class="watermark" aria-hidden="true">${pad(c.id)}</span>
        <p class="muted">Challenge ${pad(c.id)} of ${challenges.length}</p>
        <h1 class="challenge-title">${c.title}</h1>
        <div class="chip-row">
          ${categoryChip(c.category)}
          <span class="chip">${level(c.difficulty)}</span>
          <span class="chip">${icon("bolt")}${c.points} pts</span>
          ${solved
            ? html`<span class="chip chip-flag">${flagMark()}Captured</span>`
            : ""}
        </div>
      </header>
      <div class="challenge-grid">
        <article class="challenge-body">
          <section class="glass card-pad">
            <h2 class="card-label">${icon("target")}Objective</h2>
            <p class="objective">${c.briefing}</p>
          </section>
          <section class="glass card-pad">
            <h2 class="card-label">${icon("route")}How to approach it</h2>
            <ol class="playbook">
              <li>
                <span class="playbook-icon">${icon("external")}</span
                ><strong>Open the practice site</strong
                ><span>It opens in a new tab, so this page stays put.</span>
              </li>
              <li>
                <span class="playbook-icon">${icon("terminal")}</span
                ><strong>Investigate</strong
                ><span
                  >Source, network and storage in your developer tools.</span
                >
              </li>
              <li>
                <span class="playbook-icon">${icon("flag")}</span
                ><strong>Submit the flag</strong
                ><span
                  >Flags look like <code>flag{…}</code> and are
                  case-sensitive.</span
                >
              </li>
            </ol>
          </section>
          <aside class="callout">
            ${icon("bulb")}
            <div>
              <h2 class="h5">After you capture it</h2>
              <p>
                Ask what the server exposed, and which part of the exchange you
                trusted without checking.
              </p>
            </div>
          </aside>
        </article>
        <aside class="challenge-side" aria-label="Challenge tools">
          <section class="glass card-pad">
            <div class="card-title-row">
              <h2 class="card-label">${icon("globe")}Practice site</h2>
              <span class="live"
                ><span class="live-dot" aria-hidden="true"></span>Online</span
              >
            </div>
            <div class="url-box">
              <code data-copy-source>${url}</code>
              <button
                class="icon-button icon-button-small"
                type="button"
                data-copy
                hidden
              >
                ${icon("copy")}<span class="sr-only" data-copy-label
                  >Copy address</span
                >
              </button>
            </div>
            <a
              class="button button-block"
              href="${url}${context.practiceEntry
                ? `?ph=${context.practiceEntry}`
                : ""}"
              target="_blank"
              rel="noopener noreferrer"
              >Open practice site${icon("external")}<span class="sr-only">
                (opens in a new tab)</span
              ></a
            >
            <p class="help practice-help">
              Your flags are personal: open the site with this button. Using
              curl or another tool? Send the <code>ph_player</code> cookie from
              the practice site.
            </p>
          </section>
          <section
            class="glass card-pad capture-card${solved
              ? " is-captured"
              : ""}${message ? (error ? " is-wrong" : " is-correct") : ""}"
            data-capture-card
          >
            <div class="card-title-row">
              <h2 class="card-label">${icon("flag")}Capture the flag</h2>
              <p
                class="solve-status${solved ? " is-captured" : ""}"
                data-solve-status
              >
                ${solved
                  ? html`${flagMark(planted)}Captured`
                  : "Not captured yet"}
              </p>
            </div>
            ${capture
              ? html`${captureSummary(capture)}${result}
                  <details class="resubmit" ${error ? html` open` : ""}>
                    <summary>
                      ${icon("chevron-right")}Submit the flag again
                    </summary>
                    ${flagForm}
                  </details>`
              : html`${flagForm}${result}`}
            <div class="score-line">
              <span class="muted">Your score</span>
              <strong><span data-score>${state.score}</span> pts</strong>
            </div>
            <a
              class="text-link small"
              data-map-link
              href="/dashboard${planted ? `?planted=${c.id}` : ""}"
              >View your site map${icon("arrow-right")}</a
            >
          </section>
          <section class="glass card-pad">
            <h2 class="card-label">${icon("bulb")}Hints</h2>
            <p class="muted small">
              Each hint costs points once, even after you capture the flag.
            </p>
            <ul class="hint-list">
              ${hints.map(({ hint, i, open }) =>
                open
                  ? html`<li class="hint is-open" id="hint-${i + 1}">
                      <div class="hint-head">
                        <span>Hint ${i + 1}</span
                        ><span class="chip chip-small"
                          >−${hint.cost} pts used</span
                        >
                      </div>
                      <p>${hint.text}</p>
                    </li>`
                  : html`<li class="hint" id="hint-${i + 1}">
                      <div class="hint-head">
                        <span>${icon("lock")}Hint ${i + 1}</span
                        ><span class="chip chip-small">−${hint.cost} pts</span>
                      </div>
                      <form
                        method="post"
                        action="/challenges/${c.id}/hints/${i}/confirm"
                        data-hint-trigger="hint-dialog-${i + 1}"
                      >
                        ${csrfField(context.session)}<button
                          class="button button-ghost button-small button-block"
                          type="submit"
                        >
                          Reveal hint ${i + 1}
                        </button>
                      </form>
                    </li>`,
              )}
            </ul>
            ${hints
              .filter(({ open }) => !open)
              .map(({ hint, i }) => hintDialog(context, c, hint, i))}
          </section>
        </aside>
      </div>
    </section>`,
    context,
  );
}

export function hintConfirm(context, c, index) {
  const hint = c.hints[index];
  return layout(
    "Reveal hint",
    centeredCard(
      html`<span class="card-icon">${icon("bulb")}</span>
        <p class="muted small">${c.title}</p>
        <h1 class="h2">Reveal hint ${index + 1}?</h1>
        <p class="muted">${hintCostNote(hint)}</p>
        <form method="post" action="/challenges/${c.id}/hints/${index}">
          ${csrfField(context.session)}<input
            type="hidden"
            name="confirm"
            value="yes"
          />
          <div class="actions">
            <button class="button button-accent" type="submit">
              Reveal hint (−${hint.cost} pts)
            </button>
            <a class="button button-ghost" href="/challenges/${c.id}"
              >Keep investigating</a
            >
          </div>
        </form>`,
    ),
    context,
  );
}

/* ------------------------------------------------------------- Scoreboard */

export function scoreboard(context, rows, track = "core", frozenUntil = null) {
  const top = rows.slice(0, 3);
  return layout(
    "Scoreboard",
    html`<section class="container page">
      <header class="page-header">
        <div>
          <h1>Scoreboard</h1>
          <p class="muted">
            ${track === "lab" ? "Juice Shop lab." : "Core challenges."} Points
            earned, minus hints used.
          </p>
        </div>
        ${context.lab
          ? html`<nav class="segmented" aria-label="Scoreboard track">
              <a
                href="/scoreboard"
                ${track === "core" ? html` aria-current="page"` : ""}
                >Core</a
              >
              <a
                href="/scoreboard?track=lab"
                ${track === "lab" ? html` aria-current="page"` : ""}
                >Juice Shop lab</a
              >
            </nav>`
          : ""}
      </header>
      ${frozenUntil
        ? html`<p class="notice notice-phase" role="status">
            ${icon("lock")}<span
              ><strong>Scoreboard frozen.</strong> Standings show captures up to
              ${timeTag(frozenUntil)}. Final results are revealed after the
              competition.</span
            >
          </p>`
        : ""}
      ${top.length
        ? html`<ol class="podium" aria-label="Top players">
            ${top.map(
              (row, i) =>
                html`<li
                  class="glass podium-spot place-${i + 1}${row.id ===
                  context.user?.id
                    ? " is-me"
                    : ""}"
                >
                  <span class="podium-medal">${i + 1}</span>
                  ${avatar(row.username, "lg")}
                  <span class="podium-name">${row.username}</span>
                  <span class="podium-score"
                    >${fmt(row.score)}<small> pts</small></span
                  >
                  <span class="podium-flags"
                    >${flagMark()}${row.captured} flags</span
                  >
                </li>`,
            )}
          </ol>`
        : ""}
      <div class="glass table-card">
        <table class="table">
          <caption class="sr-only">
            Players ranked by score
          </caption>
          <thead>
            <tr>
              <th scope="col" class="col-rank">Rank</th>
              <th scope="col">Player</th>
              <th scope="col" class="col-num col-flags">Flags</th>
              <th scope="col" class="col-num">Score</th>
            </tr>
          </thead>
          <tbody>
            ${rows.length
              ? rows.map((row, i) => {
                  const me = row.id === context.user?.id;
                  return html`<tr${me ? html` class="is-me"` : ""}>
                    <td class="col-rank"><span class="rank-badge${i < 3 ? ` rank-${i + 1}` : ""}">${i + 1}</span></td>
                    <th scope="row"><span class="player">${avatar(row.username)}<span class="player-name">${row.username}</span>${me ? html`<span class="chip chip-small chip-accent">You</span>` : ""}</span></th>
                    <td class="col-num col-flags">${row.captured}</td>
                    <td class="col-num"><strong>${fmt(row.score)}</strong></td>
                  </tr>`;
                })
              : html`<tr>
                  <td colspan="4" class="table-empty">
                    No captures yet.
                    <a href="/register">Create an account</a> and claim the top
                    spot.
                  </td>
                </tr>`}
          </tbody>
        </table>
      </div>
      <p class="muted small table-note">
        Ties go to the earliest last capture. Players without captures follow
        those with captures; remaining ties follow sign-up order.
      </p>
    </section>`,
    { ...context, active: "scoreboard" },
  );
}

/* ---------------------------------------------------------------- Account */

export function account(context, message = "", error = false) {
  return layout(
    "Account",
    html`<section class="container page narrow">
      <header class="page-header">
        <div class="account-id">
          ${avatar(context.user.username, "xl")}
          <div>
            <h1>Account</h1>
            <p class="muted">Signed in as ${context.user.username}</p>
          </div>
        </div>
      </header>
      ${message
        ? html`<p
            role="status"
            class="notice ${error ? "is-error" : "is-success"}"
          >
            ${icon(error ? "alert" : "check")}<span>${message}</span>
          </p>`
        : ""}
      <section class="glass card-pad settings-section">
        <div class="settings-text">
          <h2 class="h4">Change password</h2>
          <p class="muted small">
            Changing your password signs out your other sessions.
          </p>
        </div>
        <form method="post" action="/account/password" class="form-stack">
          ${csrfField(context.session)}
          <div class="field">
            <label for="current-password">Current password</label>
            <input
              class="input"
              id="current-password"
              type="password"
              name="currentPassword"
              autocomplete="current-password"
              required
              maxlength="1024"
            />
          </div>
          <div class="field">
            <label for="new-password">New password</label>
            <input
              class="input"
              id="new-password"
              type="password"
              name="newPassword"
              autocomplete="new-password"
              required
              minlength="8"
              maxlength="1024"
              aria-describedby="new-password-help"
            />
            <p class="help" id="new-password-help">At least 8 characters.</p>
          </div>
          <div>
            <button class="button" type="submit">Change password</button>
          </div>
        </form>
      </section>
      <section class="glass card-pad settings-section">
        <div class="settings-text">
          <h2 class="h4">Sign out</h2>
          <p class="muted small">End this session on this device.</p>
        </div>
        <form method="post" action="/logout">
          ${csrfField(context.session)}<button
            class="button button-ghost"
            type="submit"
          >
            ${icon("logout")}Sign out
          </button>
        </form>
      </section>
      <section class="glass card-pad settings-section tone-danger">
        <div class="settings-text">
          <h2 class="h4">Reset progress</h2>
          <p class="muted small">
            Clear your captured flags and used hints in every track. Your
            account stays.
          </p>
        </div>
        <div>
          <a class="button button-danger-ghost" href="/account/reset"
            >${icon("rotate")}Review progress reset</a
          >
        </div>
      </section>
    </section>`,
    { ...context, active: "account" },
  );
}

export function resetConfirm(context) {
  return layout(
    "Reset progress",
    centeredCard(
      html`<span class="card-icon">${icon("alert")}</span>
        <h1 class="h2">Reset your progress?</h1>
        <p class="muted">
          This permanently removes your captured flags and used hints in every
          track, and your score returns to zero. Submission records are kept.
        </p>
        <form method="post" action="/account/reset" class="form-stack">
          ${csrfField(context.session)}
          <label class="check"
            ><input type="checkbox" name="confirm" value="yes" required /><span
              >I understand this can’t be undone.</span
            ></label
          >
          <div class="actions">
            <button class="button button-danger" type="submit">
              Reset my progress
            </button>
            <a class="button button-ghost" href="/account">Keep my progress</a>
          </div>
        </form>`,
      { tone: "danger" },
    ),
    context,
  );
}

/* -------------------------------------------------------------------- Lab */

export function labPage(context, items, state, url, message = "") {
  return layout(
    "Juice Shop lab",
    html`<section class="container page">
      <header class="page-header">
        <div>
          <h1>Juice Shop lab</h1>
          <p class="muted">
            An optional track on OWASP Juice Shop. It has its own score and
            doesn’t unlock core challenges.
          </p>
        </div>
        <a
          class="button button-accent"
          href="${url}"
          target="_blank"
          rel="noopener noreferrer"
          >Open Juice Shop${icon("external")}<span class="sr-only">
            (opens in a new tab)</span
          ></a
        >
      </header>
      <dl class="glass lab-stats">
        <div>
          <dt>${icon("flag")}Captured</dt>
          <dd>${state.solves.size}<small> / ${items.length}</small></dd>
        </div>
        <div>
          <dt>${icon("bolt")}Lab score</dt>
          <dd>${fmt(state.score)}<small> pts</small></dd>
        </div>
      </dl>
      <p role="status" class="result${message ? " is-info" : ""}">${message}</p>
      <ol class="lab-list">
        ${items.map(
          (c) =>
            html`<li class="glass lab-item">
              <details>
                <summary>
                  ${state.solves.has(c.id)
                    ? flagMark()
                    : html`<span class="lab-dot" aria-hidden="true"></span>`}
                  <span class="lab-title">${c.title}</span>
                  <span class="step-points"
                    >${c.points}<small> pts</small></span
                  >
                  ${icon("chevron-right", { className: "lab-chevron" })}
                </summary>
                <div class="lab-body">
                  <p>${c.briefing}</p>
                  <p class="chip-row">
                    <span class="chip chip-small">${c.category}</span>
                  </p>
                  <form
                    class="lab-form"
                    method="post"
                    action="/lab/${encodeURIComponent(c.key)}/submit"
                  >
                    ${csrfField(context.session)}
                    <div class="field">
                      <label for="lab-${c.key}">CTF flag code</label>
                      <input
                        class="input input-mono"
                        id="lab-${c.key}"
                        name="flag"
                        required
                        maxlength="512"
                        autocomplete="off"
                        spellcheck="false"
                      />
                    </div>
                    <button class="button" type="submit">Submit flag</button>
                  </form>
                </div>
              </details>
            </li>`,
        )}
      </ol>
    </section>`,
    { ...context, active: "lab" },
  );
}
