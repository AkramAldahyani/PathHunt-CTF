// Loaded in <head> so the saved theme applies before first paint.
// PathHunt is dark by default; light is an explicit choice.
(() => {
  let theme = "dark";
  try {
    if (localStorage.getItem("pathhunt-theme") === "light") theme = "light";
  } catch {
    /* Storage is optional. */
  }
  function apply() {
    document.documentElement.dataset.theme = theme;
    const button = document.querySelector("[data-theme-toggle]");
    if (!button) return;
    button.dataset.mode = theme;
    const label = `Switch to ${theme === "dark" ? "light" : "dark"} theme`;
    button.setAttribute("aria-label", label);
    button.title = label;
  }
  apply();
  document.addEventListener("DOMContentLoaded", () => {
    const button = document.querySelector("[data-theme-toggle]");
    if (!button) return;
    button.hidden = false;
    apply();
    button.addEventListener("click", () => {
      theme = theme === "dark" ? "light" : "dark";
      try {
        localStorage.setItem("pathhunt-theme", theme);
      } catch {
        /* Theme still works for this page. */
      }
      apply();
    });
  });
})();
