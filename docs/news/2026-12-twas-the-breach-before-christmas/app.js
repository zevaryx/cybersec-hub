/* app.js - "'Twas the Breach Before Christmas" (December 2026 round-up, article version).
   The hash box in the banks story runs entirely in your browser; nothing is sent anywhere.
   The deck keeps its own copy in slides/app.js. Easter eggs are listed in plans/EASTER_EGGS.md. */
(function () {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const sp = (cls, s) => `<span class="${cls}">${esc(s)}</span>`;
  const subtle = window.crypto && window.crypto.subtle;
  const enc = new TextEncoder();

  async function sha256hex(text) {
    const buf = await subtle.digest("SHA-256", enc.encode(text));
    return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
  }

  // ---------------------------------------------------------------- banks story: a hash is a label, not a lock
  let current = { digits: "", hash: "" };
  let runId = 0;

  function noteFor(d) {
    const area = d.slice(0, 3), group = d.slice(3, 5), serial = d.slice(5);
    // Easter egg: the most-used Social Security number in history.
    if (d === "078051120") return "# 078-05-1120: in 1938 a wallet sold in Woolworth stores came with a sample card printed with a real person's number. More than 40,000 people have reported it as their own, says the Social Security Administration. (No relation to Australia's Woolworths in Part 2. Wrong Woolworth, same lesson: a number everyone has seen isn't a secret.)";
    // Easter egg: the SSA's own 1940 pamphlet used a made-up number, and someone adopted it.
    if (d === "219099999") return "# 219-09-9999: a made-up number on the cover of the Social Security Board's own 1940 pamphlet. In 1962 a woman insisted it was hers, and brought the pamphlet to prove it. Even the government's examples get reused.";
    if (area === "000" || area === "666" || area >= "900" || group === "00" || serial === "0000")
      return "# the SSA never issues that one: area 000, 666 or 900+, group 00 and serial 0000 are all off-limits. Some numbers are too cursed even for the government.";
    if (d === "123456789") return "# a placeholder everyone uses. Hash it, and every tracker gets the same 64 characters.";
    return "# same input, same hash, every time. That's what lets a platform match you, and what lets anyone check guesses.";
  }

  async function update() {
    const el = $("ssn-in"), out = $("ssn-out"), noteEl = $("ssn-note");
    if (!el || !out || !noteEl) return;
    el.style.width = Math.max(11, el.value.length + 1) + "ch";
    runId++;
    const d = el.value.replace(/\D/g, "");
    if (d.length !== 9) {
      current = { digits: "", hash: "" };
      out.innerHTML = sp("m", "usage: hash --ssn <nine digits> (dashes optional)");
      noteEl.textContent = "# a US Social Security number has nine digits. Make one up.";
      return;
    }
    if (!subtle) {
      out.innerHTML = sp("bad", "this browser won't hash here (it needs a secure page, https or localhost)");
      noteEl.textContent = "";
      return;
    }
    const mine = runId;
    const h = await sha256hex(d);
    if (mine !== runId) return;
    current = { digits: d, hash: h };
    out.innerHTML = `${sp("k", "sent to the ad platform:")} ${esc(h)}`;
    noteEl.textContent = noteFor(d);
  }

  async function crack() {
    const out = $("ssn-out"), noteEl = $("ssn-note");
    if (!current.hash || !subtle) { update(); return; }
    const mine = ++runId;
    const { digits, hash } = current;
    const prefix = digits.slice(0, 5); // pretend we know the first five digits, then try every last four
    out.innerHTML = `${sp("k", "sent to the ad platform:")} ${esc(hash)}<br>${sp("y", "trying all 10,000 endings for " + prefix.slice(0, 3) + "-" + prefix.slice(3) + "-????...")}`;
    const t0 = performance.now();
    let found = null, tries = 0;
    for (let start = 0; start < 10000 && !found; start += 500) {
      const batch = [];
      for (let i = start; i < start + 500; i++) {
        const guess = prefix + String(i).padStart(4, "0");
        batch.push(sha256hex(guess).then((g) => (g === hash ? guess : null)));
      }
      const res = await Promise.all(batch);
      tries += batch.length;
      if (mine !== runId) return;
      found = res.find(Boolean) || null;
    }
    const ms = Math.max(1, performance.now() - t0);
    const perSec = tries / (ms / 1000);
    const allMin = 1e9 / perSec / 60;
    const pretty = (x) => x.slice(0, 3) + "-" + x.slice(3, 5) + "-" + x.slice(5);
    out.innerHTML = `${sp("k", "sent to the ad platform:")} ${esc(hash)}<br>` +
      (found ? `${sp("ok", "found it:")} <b>${esc(pretty(found))}</b> ${sp("m", `after ${tries.toLocaleString()} guesses in ${Math.round(ms)} ms`)}` : sp("bad", "not found (that shouldn't happen)")) +
      `<br>${sp("k", "all 1,000,000,000 numbers, in this one tab:")} ${sp("y", "about " + (allMin < 120 ? Math.round(allMin) + " minutes" : Math.round(allMin / 60) + " hours"))}`;
    noteEl.textContent = "# and that's one browser tab. A single graphics card tries billions of SHA-256 guesses a second, so a table of every possible number takes about a second to build, once, and then every lookup is instant.";
  }

  // ---------------------------------------------------------------- easter egg: the console
  function consoleHint() {
    console.log("%c'Twas the Breach Before Christmas", "font: 700 24px monospace; color: #ff2e88; text-shadow: 0 0 8px #ff2e88");
    console.log("%c'Twas the breach before Christmas, and all through the build,\nnot a token was rotated, not a runner was killed.\nThe secrets were stashed in the env vars with care,\nin hopes that no init() would ever look there.", "font: 14px monospace; color: #00f0ff");
    console.log("%cThe hash box in the banks story knows a famous number from 1938. It was sold in a wallet.", "font: 12px monospace; color: #ffd400");
  }

  function start() {
    consoleHint();
    const el = $("ssn-in"), btn = $("ssn-crack");
    if (el) { el.addEventListener("input", update); update(); }
    if (btn) btn.addEventListener("click", crack);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start); else start();
})();
