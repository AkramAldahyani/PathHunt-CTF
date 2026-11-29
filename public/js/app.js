// Progressive enhancement only: every form here also works without JavaScript.

const SVG_NS = "http://www.w3.org/2000/svg";

// Times are rendered in UTC on the server; show them in the viewer's timezone.
const timeFormat = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
  timeStyle: "short",
});

// Mirrors icon() in src/platform/views/icons.js: [path, class] pairs.
function svgIcon(paths) {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("class", "icon");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("width", "24");
  svg.setAttribute("height", "24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.8");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");
  for (const [d, cls] of paths) {
    const path = document.createElementNS(SVG_NS, "path");
    path.setAttribute("d", d);
    if (cls) path.setAttribute("class", cls);
    svg.append(path);
  }
  return svg;
}

// Mirrors flagMark() in src/platform/views/layout.js.
function flagMark(animate) {
  const mark = document.createElement("span");
  mark.className = `flag-mark${animate ? " planted" : ""}`;
  mark.setAttribute("aria-hidden", "true");
  mark.append(
    svgIcon([
      ["M5 21V4", ""],
      ["M5 4h12l-2.5 4L17 12H5z", "icon-fill"],
    ]),
  );
  return mark;
}

// Mirrors captureSummary() in src/platform/views/pages.js.
function captureSummary(points, solvedAt) {
  const list = document.createElement("dl");
  list.className = "capture-summary";
  list.dataset.captureSummary = "";
  const item = (term, className, ...value) => {
    const row = document.createElement("div");
    const dt = document.createElement("dt");
    dt.textContent = term;
    const dd = document.createElement("dd");
    if (className) dd.className = className;
    dd.append(...value);
    row.append(dt, dd);
    return row;
  };
  const unit = document.createElement("small");
  unit.textContent = " pts";
  const time = document.createElement("time");
  time.dateTime = solvedAt;
  time.textContent = timeFormat.format(new Date(solvedAt));
  list.append(
    item(
      "Points earned",
      "",
      `+${Number(points).toLocaleString("en-US")}`,
      unit,
    ),
    item("Captured", "dd-text", time),
  );
  return list;
}

// After a live capture, switch to the captured layout the server renders:
// the summary on top and the form folded behind "Submit the flag again".
function foldCapturedForm(card, form, result, data) {
  if (!card || card.querySelector("[data-capture-summary]") || !data.solvedAt)
    return;
  const summary = captureSummary(data.awarded, data.solvedAt);
  const details = document.createElement("details");
  details.className = "resubmit";
  const toggle = document.createElement("summary");
  toggle.append(svgIcon([["M9 6l6 6-6 6", ""]]), "Submit the flag again");
  form.before(summary);
  summary.after(result, details);
  details.append(toggle, form);
  // The submit button just disappeared into the closed details; keep focus
  // where the form was rather than dropping it to the page.
  toggle.focus();
}

document.querySelectorAll("[data-flag-form]").forEach((form) => {
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const button = form.querySelector("button[type='submit']");
    const card = form.closest("[data-capture-card]");
    const result = (card ?? form).querySelector("[data-submit-result]");
    card?.classList.remove("is-correct", "is-wrong");
    button.disabled = true;
    button.setAttribute("aria-busy", "true");
    result.className = "result is-pending";
    result.textContent = "Checking your flag…";
    try {
      const response = await fetch(form.action, {
        method: "POST",
        headers: { Accept: "application/json" },
        body: new URLSearchParams(new FormData(form)),
      });
      const data = await response.json();
      result.textContent =
        data.message || "The request failed. Reload the page and try again.";
      result.className = `result ${response.ok ? "is-success" : "is-error"}`;
      // Light the card: green when correct, red when wrong.
      card?.classList.add(data.correct ? "is-correct" : "is-wrong");
      if (data.correct) {
        document.querySelector("[data-score]").textContent = String(data.score);
        const status = document.querySelector("[data-solve-status]");
        status.textContent = "Captured";
        status.classList.add("is-captured");
        status.prepend(flagMark(data.planted));
        card?.classList.add("is-captured");
        document.querySelector("[data-map-link]").href =
          `/dashboard${data.planted ? `?planted=${encodeURIComponent(data.challengeId)}` : ""}`;
        form.querySelector('[name="flag"]').value = "";
        foldCapturedForm(card, form, result, data);
      }
    } catch {
      result.className = "result is-error";
      card?.classList.add("is-wrong");
      result.textContent =
        "The server could not be reached. Try again; an accepted flag is only counted once.";
    } finally {
      button.disabled = false;
      button.removeAttribute("aria-busy");
    }
  });
});

// Typing a new attempt clears the red "wrong" state.
document.querySelectorAll("[data-flag-form] [name='flag']").forEach((input) => {
  input.addEventListener("input", () =>
    input.closest("[data-capture-card]")?.classList.remove("is-wrong"),
  );
});

// Copy the practice-site address.
document.querySelectorAll("[data-copy]").forEach((button) => {
  const source = button.parentElement.querySelector("[data-copy-source]");
  const label = button.querySelector("[data-copy-label]");
  if (!source || !navigator.clipboard) return;
  button.hidden = false;
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(source.textContent.trim());
      button.classList.add("is-done");
      if (label) label.textContent = "Address copied";
      setTimeout(() => {
        button.classList.remove("is-done");
        if (label) label.textContent = "Copy address";
      }, 1600);
    } catch {
      /* Clipboard permission denied: the address stays selectable. */
    }
  });
});

// Hint purchases are confirmed in a dialog on the challenge page. Without
// JavaScript or <dialog> support, the form opens the confirmation page.
document.querySelectorAll("[data-hint-trigger]").forEach((form) => {
  const dialog = document.getElementById(form.dataset.hintTrigger);
  if (typeof dialog?.showModal !== "function") return;
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    dialog.showModal();
  });
  // The panel fills the dialog, so a click on the dialog itself is a click
  // on the backdrop around it.
  dialog.addEventListener("click", (event) => {
    if (event.target === dialog) dialog.close();
  });
});

document.querySelectorAll("time[data-local-time]").forEach((el) => {
  const date = new Date(el.dateTime);
  if (Number.isNaN(date.valueOf())) return;
  el.title = el.textContent;
  el.textContent = timeFormat.format(date);
});

// One navigation tree for desktop and mobile. Without JavaScript all links
// remain visible; on small screens the menu can collapse and close with Escape.
(() => {
  const toggle = document.querySelector("[data-admin-nav-toggle]");
  const panel = document.querySelector("[data-admin-navigation-panel]");
  if (!toggle || !panel) return;
  const mobile = matchMedia("(max-width: 959px)");
  const setOpen = (open) => {
    panel.hidden = !open;
    toggle.setAttribute("aria-expanded", String(open));
  };
  const resize = () => {
    toggle.hidden = !mobile.matches;
    setOpen(!mobile.matches);
  };
  toggle.addEventListener("click", () => setOpen(panel.hidden));
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && mobile.matches && !panel.hidden) {
      setOpen(false);
      toggle.focus();
    }
  });
  mobile.addEventListener("change", resize);
  resize();
})();

// Admin alerts: check for new flag-sharing incidents, update the badge and
// announce ones that arrive while a page is open (pop-up, plus a desktop
// notification when the admin has turned those on).
(() => {
  const link = document.querySelector("[data-admin-alerts]");
  const region = document.querySelector("[data-toast-region]");
  if (!link || !region) return;
  const badge = link.querySelector("[data-alert-badge]");
  const label = link.querySelector("[data-alert-label]");
  const storageKey = "pathhunt-desktop-alerts";
  let newest = 0;

  const desktopOn = () => {
    try {
      return (
        "Notification" in window &&
        Notification.permission === "granted" &&
        localStorage.getItem(storageKey) === "on"
      );
    } catch {
      return false;
    }
  };
  const describe = (item) =>
    `${item.player} submitted ${item.owner}'s flag for ${item.challenge}.`;

  function setCount(count) {
    link.dataset.count = String(count);
    badge.textContent = String(count);
    badge.hidden = count === 0;
    label.textContent = count
      ? `, ${count} new flag-sharing ${count === 1 ? "alert" : "alerts"}`
      : "";
  }
  function toast(item, review) {
    const card = document.createElement("div");
    card.className = "toast";
    card.setAttribute("role", "status");
    const title = document.createElement("strong");
    title.textContent = "Flag sharing detected";
    const text = document.createElement("p");
    text.textContent = describe(item);
    const actions = document.createElement("div");
    actions.className = "toast-actions";
    const open = document.createElement("a");
    open.className = "button button-small";
    open.href = review;
    open.textContent = "Review";
    const close = document.createElement("button");
    close.type = "button";
    close.className = "button button-ghost button-small";
    close.textContent = "Dismiss";
    close.addEventListener("click", () => card.remove());
    actions.append(open, close);
    card.append(title, text, actions);
    region.append(card);
    while (region.children.length > 3) region.firstElementChild.remove();
    setTimeout(() => card.remove(), 20000);
  }
  function desktop(item, review) {
    if (!desktopOn()) return;
    const notice = new Notification("PathHunt: flag sharing", {
      body: describe(item),
      tag: `pathhunt-share-${item.id}`,
    });
    notice.onclick = () => {
      window.focus();
      location.href = review;
    };
  }
  async function check(first = false) {
    try {
      const response = await fetch("/admin/alerts.json", {
        headers: { Accept: "application/json" },
        cache: "no-store",
      });
      if (!response.ok) return;
      const data = await response.json();
      // The first check only learns what is already known, so a page load
      // never replays old incidents as new pop-ups.
      if (!first)
        data.items
          .filter((item) => item.id > newest)
          .reverse()
          .forEach((item) => {
            toast(item, data.review);
            desktop(item, data.review);
          });
      newest = Math.max(newest, ...data.items.map((item) => item.id));
      setCount(data.unread);
    } catch {
      /* Offline for a moment: try again on the next check. */
    }
  }
  check(true);
  setInterval(check, 20000);
  // Re-check as soon as the admin comes back to the tab.
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") check();
  });
  document.addEventListener("pathhunt:check-alerts", () => check());

  const button = document.querySelector("[data-desktop-alerts]");
  if (!button || !("Notification" in window)) return;
  const buttonText = button.querySelector("[data-desktop-label]");
  const render = () => {
    const blocked = Notification.permission === "denied";
    const on = desktopOn();
    buttonText.textContent = blocked
      ? "Desktop alerts are blocked in this browser"
      : on
        ? "Desktop alerts on"
        : "Turn on desktop alerts";
    button.disabled = blocked;
    button.setAttribute("aria-pressed", String(on));
  };
  button.hidden = false;
  render();
  button.addEventListener("click", async () => {
    try {
      if (desktopOn()) localStorage.setItem(storageKey, "off");
      else if ((await Notification.requestPermission()) === "granted")
        localStorage.setItem(storageKey, "on");
    } catch {
      /* Storage unavailable: the browser permission still applies. */
    }
    render();
  });
})();
