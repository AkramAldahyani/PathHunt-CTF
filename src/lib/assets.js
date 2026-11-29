import express from "express";
import path from "node:path";
import { root } from "../config.js";

export function mountAssets(app) {
  app.use(
    "/css",
    express.static(path.join(root, "public/css"), { dotfiles: "deny" }),
  );
  app.use(
    "/js",
    express.static(path.join(root, "public/js"), { dotfiles: "deny" }),
  );
  // Only font files are public, never node_modules or the repository root.
  app.use(
    "/fonts/sans",
    express.static(
      path.join(
        root,
        "node_modules/@fontsource-variable/plus-jakarta-sans/files",
      ),
      { dotfiles: "deny" },
    ),
  );
  app.use(
    "/fonts/mono",
    express.static(
      path.join(root, "node_modules/@fontsource-variable/jetbrains-mono/files"),
      { dotfiles: "deny" },
    ),
  );
}
