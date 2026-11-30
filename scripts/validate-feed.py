#!/usr/bin/env python3
"""Sanity-check an RSS 2.0 file against the spec's required parts. Usage: validate-feed.py feed.xml"""
import sys, xml.etree.ElementTree as ET
from email.utils import parsedate_to_datetime
from urllib.parse import urlparse
errs = []
t = ET.parse(sys.argv[1]); rss = t.getroot()
if rss.tag != 'rss' or rss.get('version') != '2.0': errs.append('root must be <rss version="2.0">')
ch = rss.find('channel')
if ch is None: sys.exit('no <channel>')
for req in ('title', 'link', 'description'):
    if not (ch.findtext(req) or '').strip(): errs.append(f'channel <{req}> missing')
A = '{http://www.w3.org/2005/Atom}link'
self_ = ch.find(A)
if self_ is None or self_.get('rel') != 'self': errs.append('channel atom:link rel="self" missing')
for d in ('lastBuildDate', 'pubDate'):
    v = ch.findtext(d)
    if v:
        try: parsedate_to_datetime(v)
        except Exception: errs.append(f'channel {d} not RFC 822: {v}')
guids, n = set(), 0
for it in ch.findall('item'):
    n += 1
    if not (it.findtext('title') or it.findtext('description')): errs.append(f'item {n}: needs title or description')
    for f in ('link', 'guid'):
        v = it.findtext(f) or ''
        if urlparse(v).scheme not in ('http', 'https'): errs.append(f'item {n}: bad {f} {v!r}')
    g = it.findtext('guid')
    if g in guids: errs.append(f'item {n}: duplicate guid {g}')
    guids.add(g)
    try: parsedate_to_datetime(it.findtext('pubDate'))
    except Exception: errs.append(f'item {n}: bad pubDate {it.findtext("pubDate")!r}')
    if not it.findtext('category'): errs.append(f'item {n}: no category')
print(f'{n} items; ' + ('valid' if not errs else f'{len(errs)} problems'))
for e in errs: print('  ' + e)
sys.exit(1 if errs else 0)
