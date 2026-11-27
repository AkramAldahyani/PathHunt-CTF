class Html {
  constructor(value) {
    this.value = value;
  }
  toString() {
    return this.value;
  }
}
export function escape(value) {
  return String(value ?? "").replace(
    /[&<>"']/g,
    (char) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        char
      ],
  );
}
function render(value) {
  if (value instanceof Html) return value.value;
  if (Array.isArray(value)) return value.map(render).join("");
  return escape(value);
}
// Only literal template structure is trusted. Every interpolated string is escaped.
export function html(strings, ...values) {
  return new Html(
    strings.reduce(
      (out, part, i) =>
        out + part + (i < values.length ? render(values[i]) : ""),
      "",
    ),
  );
}
