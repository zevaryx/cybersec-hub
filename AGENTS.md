# AGENTS.md — cybersec hub

Rules for AI agents working on this repository (talks, news and tooling).
Where these rules conflict with an agent's defaults, these win.

## The project

- All talks and news live here: `docs/` is served by GitHub Pages at
  https://zevaryx.github.io/cybersec-hub/. The old `crypto_101` repository is
  only a redirect; don't edit content there.
- Layout: `docs/index.html` + `docs/hub.css` (front page), `docs/shared/`
  (deck.css theme, deck.js slide engine, crypto.js maths, fonts),
  `docs/talks/<slug>/` (index.html with a `deck-config` block, app.js, talk.css),
  `docs/news/` (articles, round-ups and breaking stories), `scripts/` (feed
  tools), `tools/` (probes, screenshots, og-images), `template/` +
  `new-talk.sh` (new talks).
- **Plans are a separate, private repository** (`cybersec-hub-plans`, cloned
  next to this one as `../plans/`): talk outlines in `general/`, `developer/`,
  `security/` (`NN-slug.md`, in recommended order, indexed by its README), news
  briefs and saved sources in `news/`, and `EASTER_EGGS.md`. Never copy plans,
  drafts or saved third-party articles into this public repo. Same Git rules
  apply there.
- Ignore the old `talks/cybersec` folder; it was a one-off.

## Accuracy comes first

- **Read sources in full** before publishing claims from them: the paper, the
  advisory, the article itself, not its abstract, README, press coverage or
  Wikipedia. If a source is too long to read in full, say exactly which parts
  were read.
- **Attribute precisely.** Quote who actually said it (a journalist's narration
  is not the interviewee's words). Keep quotes verbatim.
- **Label certainty** in news: verified (primary sources or checked by us),
  reported (attributed, unconfirmed), inference (whose), speculation, unknown.
  Never present an inference as an official statement.
- **Don't quote dates, numbers or algorithms second-hand** when the primary
  document exists. If a site blocks automated fetching, ask the user to save
  the page or PDF rather than relying on summaries.
- **Check every quote** against the source text before publishing.
- Fact-checking agents work alone (no sub-agents); a page-reading helper is fine.
- Defender-framed always: explain attacks and their lessons, never give
  exploitation how-tos.

## Easter eggs and interactions

- Every talk and every news post gets whimsical easter eggs and interactive
  demos (hidden inputs, console messages, pop-culture nods, small rewards).
- Eggs must be **kind** (joke at incidents and companies, never at individual
  engineers) and **true** (check facts behind every joke).
- Log every egg added, changed or removed in `plans/EASTER_EGGS.md` in the same
  piece of work (and in a talk's title-slide "Eggs" note).

## Talks

- Start from the talk's plan. Reuse the shared deck engine, theme and crypto.js;
  talk-specific styles go in the talk's `talk.css`.
- Include evergreen good practice (readable code, testing edge cases, commit
  hygiene, docs, tooling), not only incident-driven lessons; incidents are
  supporting callouts.
- A finished talk needs: its card in its hub track, the front page's
  "Newest talk" card, a README row and section, *(built)* in
  `plans/README.md`, a Built note in its plan, and its eggs logged.
- Only finished talks appear on the front page (no "coming soon" cards for plans).

## News

- **Every news page is a reporting-style article by default**, in the house
  style of `docs/news/2026-11-anthropic-lattice-papers/`: byline (kind and
  date), lede, short box, table of contents, sections with their sources,
  what to do, go deeper. Its interactions live in the article's `app.js`.
- **Every article page** starts its `<body>` with
  `<a class="skip-link" href="#main">Skip to the content</a>`, has
  `<main id="main" tabindex="-1" …>`, and loads `news/article-nav.js` last. That
  script keeps the contents list in reach (beside the text on wide screens, a
  "Contents" button on narrow ones). Decks get the same help from `deck.js`.
- **Corrections** to a published article are marked and dated where the claim
  was, with a short note under the byline.
- **Skip cryptocurrency angles.** Don't cover what a story means for Bitcoin,
  Ethereum or other cryptocurrencies, and don't use crypto-industry outlets
  (CoinDesk, The Block, crypto blogs) as sources for that angle. If a source is
  otherwise useful, use it for the non-crypto facts only.
- **Monthly round-up: every month, always in two versions**, an article at
  `docs/news/YYYY-MM-slug/` and a slide deck at `…/slides/`, with a "Present as
  slides" bar under the lede. Never ship one without the other. The article's
  title is animated like the deck's title slide (glitch plus the month's motif);
  see the plans repo's AGENTS.md.
- **Standalone stories** go at `docs/news/YYYY-MM-slug/`, article only unless a
  deck is asked for.
- **Round-up publish day** is the last day of the month (or the Friday before,
  if that's a weekend). Until then: don't link it, don't commit it with other
  work. On publish day, regenerate its og-image.
- **News plan files:** monthly round-ups are planned in
  `plans/news/YYYY/MM/YYYY-MM.md` from `plans/news/monthly-template.md`; the
  rules (Articles is the user's list, suggestions go in Dig Deeper, notes below
  the `---`) are in `plans/AGENTS.md`.
- News index entries: `<li class="talk" data-date="YYYY-MM-DD"
  data-published="ISO time" data-kind="roundup|story">`. The front page
  features the latest news article of either kind.

### Breaking news

- `docs/breaking.js` is the single list (strict JSON between `/*DATA*/` and
  `/*END*/`): BREAKING, DEVELOPING, UPDATED or RETIRED (shown as ARCHIVED).
  Briefs are in `plans/news/breaking/`.
- Articles at `docs/news/breaking/<slug>/` with an update log
  (`<li id="u-YYYY-MM-DD-HHMM">`, newest first) and sources.
  Pages load `docs/update-log.js` (`<script src="../../../update-log.js">`),
  which folds all but the newest three entries behind a button; keep the log one
  `<ol class="update-log">`, since `make-feed.py` reads it from the HTML.
- Breaking stories go live only when the user says. Stamp times with the real
  local time (`TZ=America/Denver date`), in MST.
- On every update: add an update-log entry, bump "last updated" in the article
  and `updated` in `breaking.js`, rebuild the feed, run the page probe.
- When updates slow but the story still matters, move it from BREAKING to
  DEVELOPING: set `status` to DEVELOPING, `feedStatus` to BREAKING and
  `statusSince` to the ISO time of the log entry that announces the change (so
  earlier feed items keep their titles), and change the page's banner chip and
  text ("This story is still developing."). Update the link previews too:
  "Breaking:" in `<title>`, the description and `og:title`, the `og:image:alt`,
  and regenerate `og-image.png` with `tools/page-probe/make-og.sh` and the new
  status, adding a `?v=` to the `og:image` URL so Discord and others refetch it.
- When updates slow (the news cycle has moved on), even if questions are still
  open: write it up as a standalone story with a "What we still don't know"
  section, set the breaking entry to RETIRED with `feedStatus` keeping its old
  status (if it was DEVELOPING, keep `statusSince` and add `"statusSinceAs":
  "DEVELOPING"` so those feed items keep their titles too), change the live page's banner to ARCHIVED with a link to the article,
  add a final "Archived" log entry, and otherwise keep the live page as it
  stood. Point links elsewhere on the site (talk decks, round-ups) at the new
  article. If the open questions are answered later, that's a new standalone
  article linked from the first, not a reopened breaking page.
- The news page lists live breaking stories; RETIRED ones fold behind a closed
  "Archived stories (N)" toggle (drawn by `breaking.js`).
- Article pages load deck.css, so deck classes reused in articles (e.g.
  `.timeline`, `.callout b`) need `.article-page` overrides in hub.css. Check
  any new reuse with a screenshot.

### RSS feed

- `docs/feed.xml` is generated; never edit it by hand:
  `python3 scripts/make-feed.py docs`, then `python3 scripts/validate-feed.py
  docs/feed.xml`. `--check` reports staleness.

## Checking your work

- Probe pages before finishing, from the repository root:
  `tools/page-probe/probe-page.sh docs /path/ ...` for articles and pages,
  `tools/deck-probe/probe-deck.sh docs <deck path>` for decks. Every width must
  be clean.
- Look at screenshots (`tools/page-probe/shot.sh`) at desktop and phone widths
  (390 px). It ignores `#hash`; to see a lower section, screenshot a temporary
  page with just that section, then delete it.
- `node --check` every script you write or change.
- Check tag balance and duplicate ids after every HTML edit:
  `python3 -I /opt/claude-tooling/html-balance/check.py <page> ...` (the probes
  don't catch broken markup).
- Hub tools go in `tools/` with a README; keep work files out of `/tmp` (it has
  filled up before).

## Git

- Commit or push only when the user asks.
- Commit as the repository's configured identity (zevaryx), signed with the
  default SSH key (`git commit -S`); confirm a "Good" signature with
  `git log --show-signature`.
- **No AI attribution**: no Co-Authored-By or "generated with" trailers.
- Stage specific files, never unfinished round-ups or unrelated work.

## Shell quirks on this machine

- `rm` and `cp` are interactive aliases: use `command rm` and `command cp`.
- `ls` is aliased to eza and can hang non-interactive shells: use `find`.
- `pkill -f` can kill the calling shell; stop background servers another way.
