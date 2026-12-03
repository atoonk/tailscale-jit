// Theme: "system" (default), "light" or "dark". Loaded synchronously from
// <head> (the CSP forbids inline script) so data-theme is set before first
// paint. Storage may be blocked, so every access is wrapped.
(function () {
  var root = document.documentElement;
  function get() { try { return localStorage.getItem("jit.theme") || "system"; } catch (e) { return "system"; } }
  function apply(t) {
    if (t === "light" || t === "dark") root.setAttribute("data-theme", t);
    else root.removeAttribute("data-theme");
  }
  function mark(t) {
    document.querySelectorAll("[data-theme-set]").forEach(function (b) {
      var on = b.getAttribute("data-theme-set") === t;
      b.classList.toggle("on", on);
      b.setAttribute("aria-pressed", on ? "true" : "false");
    });
  }
  apply(get());
  document.addEventListener("DOMContentLoaded", function () {
    mark(get());
    document.querySelectorAll("[data-theme-set]").forEach(function (b) {
      b.addEventListener("click", function () {
        var t = b.getAttribute("data-theme-set");
        try { if (t === "system") localStorage.removeItem("jit.theme"); else localStorage.setItem("jit.theme", t); } catch (e) { /* storage blocked: applies for this page only */ }
        apply(t); mark(t);
      });
    });
  });
})();
