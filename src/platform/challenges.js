const definitions = [
  [
    "html-source",
    "HTML source",
    "Page inspection",
    "Beginner",
    100,
    "/inspect-me-H3L.html",
    "A page contains more than the browser draws. Inspect what the server sent and look for something left behind.",
    [
      "Compare the rendered page with its original HTML.",
      "View page source and read the HTML comments.",
    ],
    ["/inspect-me-H3L.html"],
  ],
  [
    "css-leak",
    "CSS leak",
    "Page inspection",
    "Beginner",
    100,
    "/hidden-entry-9xA.html",
    "The page brings its own supporting files. Follow the stylesheet and examine what else it contains.",
    [
      "Find the stylesheet linked in the document head.",
      "Open that CSS resource directly and inspect its comments.",
    ],
    ["/hidden-entry-9xA.html", "/assets/style-secret.css"],
  ],
  [
    "base64-javascript",
    "Base64 JavaScript",
    "Encoding",
    "Intermediate",
    150,
    "/js-vault-3kL.html",
    "An encoded value is still readable data. Inspect the page scripts and work out how to reverse their transformation.",
    [
      "Look at the external JavaScript loaded by this page.",
      "The browser function atob decodes Base64 strings.",
    ],
    ["/js-vault-3kL.html", "/assets/vault.js"],
  ],
  [
    "robots-recon",
    "Robots recon",
    "Discovery",
    "Intermediate",
    150,
    "/robot-zone.html",
    "Crawlers receive instructions of their own. Find the site’s crawler instructions and follow the evidence.",
    [
      "Look for the standard crawler instruction file at the site root.",
      "Read /robots.txt, including its comments.",
    ],
    ["/robot-zone.html", "/robots.txt"],
  ],
  [
    "directory-guessing",
    "Directory guessing",
    "Discovery",
    "Intermediate",
    150,
    "/admin-hidden.html",
    "An unlinked development panel is still a reachable directory. Try plausible names for it on the practice site.",
    [
      "Try directory names that combine a team or purpose with a tool.",
      "Try /dev-panel/ on the challenge site. It is not listed in robots.txt.",
    ],
    ["/admin-hidden.html", "/dev-panel/"],
  ],
  [
    "http-headers",
    "HTTP headers",
    "HTTP",
    "Intermediate",
    200,
    "/header-secret.html",
    "The response body is only part of the exchange. Examine the metadata attached to the server’s response.",
    [
      "Use the Network tab and reload the target page.",
      "Open the document request and inspect its X-Survey-Flag response header.",
    ],
    ["/header-secret.html"],
  ],
  [
    "cookie-tampering",
    "Cookie tampering",
    "Trust boundaries",
    "Intermediate",
    200,
    "/cookie-room.html",
    "This target trusts a role supplied by your browser. Inspect its cookies, change that claim, then ask the server for the page again.",
    [
      "Inspect the role cookie for the challenge hostname.",
      "Set role to admin, then reload the target page.",
    ],
    ["/cookie-room.html"],
  ],
  [
    "hidden-api",
    "Hidden API",
    "HTTP",
    "Intermediate",
    200,
    "/api-door.html",
    "A page can request more data than it displays. Follow the network request and read the complete response.",
    [
      "Reload with the Network tab open and filter for Fetch/XHR.",
      "Read the JSON response from /api/hidden-data.",
    ],
    ["/api-door.html", "/api/hidden-data"],
  ],
  [
    "client-side-login",
    "Client-side login",
    "Trust boundaries",
    "Advanced",
    250,
    "/login-gate.html",
    "This demonstration checks credentials in the browser. Read the logic and determine why it cannot protect a secret.",
    [
      "Inspect the JavaScript that handles the target’s login form.",
      "Read the comparison values in /assets/login.js and use them in the form.",
    ],
    ["/login-gate.html", "/assets/login.js"],
  ],
  [
    "fragment-reassembly",
    "Fragment reassembly",
    "Synthesis",
    "Advanced",
    300,
    "/final-gate.html",
    "The last marker is split across the page and its resources. Find the numbered fragments and join them in order.",
    [
      "Inspect HTML source, the linked stylesheet and the script.",
      "Combine fragment 1 in HTML, fragment 2 in CSS and fragment 3 in JavaScript without spaces.",
    ],
    ["/final-gate.html", "/assets/fragments.css", "/assets/fragments.js"],
  ],
];
export const challenges = definitions.map(
  (
    [slug, title, category, difficulty, points, path, briefing, hints, nodes],
    index,
  ) => ({
    id: String(index + 1),
    slug,
    title,
    category,
    difficulty,
    points,
    path,
    briefing,
    nodes,
    hints: hints.map((text, i) => ({
      text,
      cost: Math.round(points * [0.1, 0.25][i]),
    })),
  }),
);
export function isUnlocked(challenge, solves, mode) {
  return (
    mode === "open" ||
    challenge.id === "1" ||
    solves.has(challenge.id) ||
    solves.has(String(Number(challenge.id) - 1))
  );
}
export function surveyRank(count, total = challenges.length) {
  const fraction = total ? count / total : 0;
  if (fraction >= 1) return "Cartographer";
  if (fraction >= 0.7) return "Trail finder";
  if (fraction >= 0.3) return "Explorer";
  return "New surveyor";
}
