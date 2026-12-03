# deck-probe

Checks a cybersec-hub deck for overflow and JS errors at the standard sizes:
slides view at 1920x1080, 1440x900, 1280x800, 1024x768 and scroll view at 390, 360, 320 wide.

    tools/deck-probe/probe-deck.sh docs talks/fuzzing
    tools/deck-probe/probe-deck.sh docs news/2026-11-the-day-the-air-stood-still

Needs python3 and firefox (headless). Each run picks a random high port and fresh Firefox
profiles, and cleans both up on exit. Work files go in ~/.cache/deck-probe (not /tmp) unless a WORKDIR is given. Exit status is 0 when every size is clean.

server.py also supports screenshots / og-images via `/__harness?w=&h=&v=slides&tag=shot`
plus `only=<slide-id>` (show one slide), `og=1` (hide deck controls), `end=1` (jump animations to
their end state) and `hash=<slide-id>`; capture with `firefox --headless --screenshot`.
