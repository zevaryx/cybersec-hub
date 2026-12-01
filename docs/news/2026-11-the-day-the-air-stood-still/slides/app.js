/* app.js - "Cyber in the News: The Day the Air Stood Still" (November 2026).
   The freezer controller on the title slide is a joke in your browser; nothing is sent anywhere. */
(function () {
  "use strict";

  // --------------------------------------------------------------------------- helpers
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const sp = (cls, s) => `<span class="${cls}">${esc(s)}</span>`;
  function bind(ids, fn) { for (const id of [].concat(ids)) $(id).addEventListener("input", fn); fn(); }

  // --------------------------------------------------------------------------- title: anyone can type a number
  function hero() {
    const el = $("hero-in"), v = el.value.trim();
    el.style.width = Math.max(4, el.value.length + 1) + "ch";
    const t = Number(v.replace(",", "."));
    if (v === "" || !Number.isFinite(t)) {
      $("hero-out").innerHTML = sp("m", "usage: set-temp --celsius <number>");
      $("hero-note").textContent = "# no number, no change. (No password either. That's the problem.)";
      return;
    }
    const ok = t <= -18;
    $("hero-out").innerHTML = `${sp("k", "freezer 3:")} ${esc(t)}°C ${t < -273.15 ? sp("bad", "error: below absolute zero") : ok ? sp("ok", "frozen food is safe") : t <= 4 ? sp("y", "thawing") : sp("bad", "everything is spoiling")}<br>${sp("k", "authenticated as:")} ${sp("bad", "nobody (none required)")}`;
    let note = ok ? "# -18°C or colder: where frozen food should be. Nobody asked who you were, though."
      : t <= 4 ? "# fridge temperature, in a freezer. The ice cream has noticed."
      : "# the freezer did what it was told. It never asked who was telling it.";
    if (t === 50) note = "# 50°C: what one Swedish store says its freezers were set to. Sauna temperature, frozen-food aisle.";
    else if (t === 451) note = "# Fahrenheit 451? This controller speaks Celsius. Either way, the books and the fish fingers are done.";
    else if (t < -273.15) note = "# colder than absolute zero (-273.15°C). Even a hacked controller can't do that.";
    else if (t === -273.15 || t === -273) note = "# absolute zero, near enough. Your ice cream will keep. Your electricity bill won't.";
    $("hero-note").textContent = note;
  }

  // --------------------------------------------------------------------------- easter eggs
  function consoleHint() {
    console.log("%cThe Day the Air Stood Still", "font: 700 24px monospace; color: #ff2e88; text-shadow: 0 0 8px #ff2e88");
    console.log("%cThe freezer on the title slide takes any number from anyone. Try a temperature from a famous book title, or one colder than physics allows.", "font: 14px monospace; color: #00f0ff");
  }

  function start() {
    consoleHint();
    bind("hero-in", hero);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start); else start();
})();
