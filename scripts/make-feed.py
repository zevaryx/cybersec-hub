#!/usr/bin/env python3
"""Build feed.xml (RSS 2.0) for the cybersec hub from the pages themselves.

Usage: make-feed.py DOCS_ROOT [--base https://zevaryx.github.io/cybersec-hub/] [--check]
  --check  build in memory and exit 1 if DOCS_ROOT/feed.xml would change (for CI or a pre-commit check)

Sources (nothing is typed twice):
  breaking.js                  the list between /*DATA*/ and /*END*/ (strict JSON)
  news/breaking/<id>/index.html  each <ol class="update-log"> entry: <li id="u-..."><time datetime="ISO">..</time> text</li>
  news/index.html              each <li class="talk" data-date data-published data-kind> article
  index.html                   Crypto 101's featured card and every .talk-card inside <section class="track" id="...">
  git                          a talk's or episode's pubDate = the commit that first added its index.html

Breaking items: ONE FEED ITEM PER UPDATE-LOG ENTRY (guid = article URL + #entry-id). The first entry's
title is "STATUS: headline"; later ones are "UPDATE · STATUS: headline". Readers dedupe by guid, so a
new update shows up as a new item instead of silently changing an old one.
The output is deterministic (lastBuildDate = newest item), so re-running without changes leaves the file alone."""
import sys, os, re, json, subprocess, html, argparse
from datetime import datetime, timezone
from email.utils import format_datetime
from html.parser import HTMLParser
from xml.sax.saxutils import escape

ap = argparse.ArgumentParser()
ap.add_argument('root'); ap.add_argument('--base', default='https://zevaryx.github.io/cybersec-hub/'); ap.add_argument('--check', action='store_true')
a = ap.parse_args()
ROOT, BASE = os.path.realpath(a.root), a.base.rstrip('/') + '/'

def read(rel): return open(os.path.join(ROOT, rel), encoding='utf-8').read()
def text(fragment):                       # strip tags, unescape, squash spaces
    class P(HTMLParser):
        def __init__(s): super().__init__(); s.out = []
        def handle_data(s, d): s.out.append(d)
    p = P(); p.feed(fragment); return re.sub(r'\s+', ' ', html.unescape(''.join(p.out))).strip()
def git_added(rel):                        # date the file was first committed, or None
    try:
        out = subprocess.run(['git', '-C', ROOT, 'log', '--diff-filter=A', '--follow', '--format=%aI', '--', rel],
                             capture_output=True, text=True, check=True).stdout.split()
        return datetime.fromisoformat(out[-1]) if out else None
    except Exception:
        return None

items = []   # dicts: title, link, guid, date, desc, cat

# ---- breaking
src = read('breaking.js')
m = re.search(r'const BREAKING = /\*DATA\*/(.*?)/\*END\*/', src, re.S)
if not m: sys.exit('breaking.js: no /*DATA*/ ... /*END*/ block')
for b in json.loads(m.group(1)):
    url = BASE + b['url']
    page = os.path.join(b['url'], 'index.html')
    log = re.search(r'<ol class="update-log">(.*?)</ol>', read(page), re.S)
    entries = re.findall(r'<li id="([^"]+)"><time datetime="([^"]+)">.*?</time>(.*?)</li>', log.group(1), re.S) if log else []
    if not entries: sys.exit(f'{page}: no update-log entries')
    entries.sort(key=lambda e: datetime.fromisoformat(e[1]))
    for n, (eid, iso, body) in enumerate(entries):
        last = n == len(entries) - 1
        old = b.get('feedStatus', b['status'])   # older items keep their status
        if 'statusSince' in b and datetime.fromisoformat(iso) >= datetime.fromisoformat(b['statusSince']):
            old = b.get('statusSinceAs', b['status'])  # entries from the status change on use the new status
                                                       # (statusSinceAs: that status, when the story has since moved on, e.g. DEVELOPING then RETIRED)
        st = 'ARCHIVED' if (b['status'] == 'RETIRED' and last) else old
        title = f"{st}: {b['title']}" if n == 0 else f"UPDATE · {st}: {b['title']}"
        items.append(dict(title=title, link=f'{url}#{eid}', guid=f'{url}#{eid}', date=datetime.fromisoformat(iso),
                          desc=(text(body) + ' ' + b['summary']) if n == 0 else text(body), cat='Breaking'))

# ---- news articles: monthly round-ups (data-kind="roundup") and standalone stories (data-kind="story")
news = re.sub(r'<!--.*?-->', '', read('news/index.html'), flags=re.S)
for attrs, li in re.findall(r'<li class="talk"([^>]*)>(.*?)</li>', news, re.S):
    h = re.search(r'<h3><a href="([^"]+)">(.*?)</a></h3>', li)
    desc = re.findall(r'<p>(.*?)</p>', li, re.S)
    folder = 'news/' + h.group(1).strip('/')
    kind = re.search(r'data-kind="([^"]+)"', attrs)
    pub = re.search(r'data-published="([^"]+)"', attrs)
    prefix = 'Cyber in the News: ' if not kind or kind.group(1) == 'roundup' else ''
    date = datetime.fromisoformat(pub.group(1)) if pub else (git_added(folder + '/index.html') or datetime.now(timezone.utc))
    items.append(dict(title=prefix + text(h.group(2)), link=BASE + folder + '/', guid=BASE + folder + '/',
                      date=date, desc=text(desc[0]) if desc else '', cat='News'))

# ---- talks
hub = read('index.html')
def add_talk(card, cat):
    h = re.search(r'<h3><a href="([^"]+)">(.*?)</a></h3>', card)
    pitch = re.search(r'<p class="card-pitch">(.*?)</p>', card, re.S)
    folder = h.group(1).strip('/')
    if any(i['link'] == BASE + folder + '/' for i in items): return
    items.append(dict(title=text(h.group(2)), link=BASE + folder + '/', guid=BASE + folder + '/',
                      date=git_added(folder + '/index.html') or datetime.now(timezone.utc), desc=text(pitch.group(1)) if pitch else '', cat=cat))
for card in re.findall(r'<article class="feat-card">(.*?)</article>', hub, re.S):
    if 'talks/crypto-101/' in card: add_talk(card, 'General')
for tid, body in re.findall(r'<section class="track" id="([^"]+)"[^>]*>(.*?)</section>', hub, re.S):
    for card in re.findall(r'<li class="talk-card">(.*?)</li>', body, re.S):
        add_talk(card, tid.capitalize())

# ---- write
items.sort(key=lambda i: (i['date'], i['title']), reverse=True)
newest = items[0]['date']
def rfc(d): return format_datetime(d if d.tzinfo else d.replace(tzinfo=timezone.utc))
out = ['<?xml version="1.0" encoding="utf-8"?>',
       '<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">', '<channel>',
       '  <title>zevaryx · cybersec hub</title>', f'  <link>{escape(BASE)}</link>',
       f'  <atom:link href="{escape(BASE)}feed.xml" rel="self" type="application/rss+xml"/>',
       '  <description>Breaking security news, the monthly Cyber in the News episodes, and talks on cryptography and cybersecurity by zevaryx.</description>',
       '  <language>en</language>', f'  <lastBuildDate>{rfc(newest)}</lastBuildDate>',
       '  <generator>cybersec-hub scripts/make-feed.py</generator>']
for i in items:
    out += ['  <item>', f'    <title>{escape(i["title"])}</title>', f'    <link>{escape(i["link"])}</link>',
            f'    <guid isPermaLink="true">{escape(i["guid"])}</guid>', f'    <pubDate>{rfc(i["date"])}</pubDate>',
            f'    <category>{escape(i["cat"])}</category>', f'    <description>{escape(i["desc"])}</description>', '  </item>']
out += ['</channel>', '</rss>', '']
xml = '\n'.join(out)
dest = os.path.join(ROOT, 'feed.xml')
old = open(dest, encoding='utf-8').read() if os.path.exists(dest) else None
if a.check:
    print('feed.xml is up to date' if old == xml else 'feed.xml is OUT OF DATE: run make-feed.py'); sys.exit(0 if old == xml else 1)
if old != xml: open(dest, 'w', encoding='utf-8').write(xml)
print(f'{"wrote" if old != xml else "unchanged"} {dest}: {len(items)} items, newest {rfc(newest)}')
