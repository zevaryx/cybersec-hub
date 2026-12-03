# page-probe

Checks, screenshots and og-images for plain (non-deck) pages of a static site. Decks have their own
probe in `../deck-probe`. Needs python3 and firefox (headless). Every script picks a random high port,
uses fresh Firefox profiles, stops only its own server and keeps work files in `~/.cache/page-probe`
(cleaned up), not `/tmp`.

    # horizontal overflow + JS errors at 1920/1440/1280/1024/390/360/320 wide; exit 0 when all clean
    tools/page-probe/probe-page.sh docs / /news/ /news/breaking/pqc-break/

    # a viewport screenshot (add "reduced" for prefers-reduced-motion)
    tools/page-probe/shot.sh SITE_ROOT '/path/?query#hash' 1440 900 out.png [reduced]

    # a 1200x630 og-image in the cybersec-hub theme (uses the site's /shared/deck.css and /hub.css)
    tools/page-probe/make-og.sh SITE_ROOT out.png "Headline" "Kicker" DEVELOPING "Subtitle"

"Too wide" lists elements past the right edge that aren't inside something that clips or scrolls
sideways (tickers, scrollable tables and code blocks don't count); "page scrolls sideways" is the real test.
