/* app.js - "The Day the Air Stood Still" (November 2026 round-up, article version).
   The freezer controller in the freezer story is a joke in your browser; nothing is sent anywhere.
   The deck keeps its own copy in slides/app.js. Easter eggs are listed in plans/EASTER_EGGS.md. */
(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const sp = (cls, s) => `<span class="${cls}">${esc(s)}</span>`;

  // ---------------------------------------------------------------- freezer story: anyone can type a number
  function freezer() {
    const el = $("hero-in"), out = $("hero-out"), noteEl = $("hero-note");
    if (!el || !out || !noteEl) return;
    const v = el.value.trim();
    el.style.width = Math.max(4, el.value.length + 1) + "ch";
    const t = Number(v.replace(",", "."));
    if (v === "" || !Number.isFinite(t)) {
      out.innerHTML = sp("m", "usage: set-temp --celsius <number>");
      noteEl.textContent = "# no number, no change. (No password either. That's the problem.)";
      return;
    }
    const ok = t <= -18;
    out.innerHTML = `${sp("k", "freezer 3:")} ${esc(t)}°C ${t < -273.15 ? sp("bad", "error: below absolute zero") : ok ? sp("ok", "frozen food is safe") : t <= 4 ? sp("y", "thawing") : sp("bad", "everything is spoiling")}<br>${sp("k", "authenticated as:")} ${sp("bad", "nobody (none required)")}`;
    let note = ok ? "# -18°C or colder: where frozen food should be. Nobody asked who you were, though."
      : t <= 4 ? "# fridge temperature, in a freezer. The ice cream has noticed."
      : "# the freezer did what it was told. It never asked who was telling it.";
    if (t === 50) note = "# 50°C: what one Swedish store says its freezers were set to. Sauna temperature, frozen-food aisle.";
    else if (t === 451) note = "# Fahrenheit 451? This controller speaks Celsius. Either way, the books and the fish fingers are done.";
    else if (t < -273.15) note = "# colder than absolute zero (-273.15°C). Even a hacked controller can't do that.";
    else if (t === -273.15 || t === -273) note = "# absolute zero, near enough. Your ice cream will keep. Your electricity bill won't.";
    noteEl.textContent = note;
  }

  // ---------------------------------------------------------------- easter egg: the console
  function consoleHint() {
    console.log("%cThe Day the Air Stood Still", "font: 700 24px monospace; color: #ff2e88; text-shadow: 0 0 8px #ff2e88");
    console.log("%cThe freezer in the first story takes any number from anyone. Try a temperature from a famous book title, or one colder than physics allows.", "font: 14px monospace; color: #00f0ff");
  }

  function start() {
    consoleHint();
    const el = $("hero-in");
    if (el) { el.addEventListener("input", freezer); freezer(); }
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start); else start();
})();
