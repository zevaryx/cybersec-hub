"""Static server for the cybersec-hub docs root that can inject probe.js into one deck.
Usage: python3 server.py PORT DOCS_ROOT OUT_DIR DECK_PATH   (DECK_PATH e.g. talks/fuzzing or news/2026-11-slug)"""
import http.server, sys, os, urllib.parse
PORT, ROOT, OUT, DECK = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4].strip('/')
PROBE = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'probe.js')).read()
class H(http.server.SimpleHTTPRequestHandler):
    def __init__(s, *a, **k): super().__init__(*a, directory=ROOT, **k)
    def log_message(s, *a): pass
    def _send(s, b, ct):
        s.send_response(200); s.send_header('Content-Type', ct); s.send_header('Content-Length', str(len(b))); s.end_headers(); s.wfile.write(b)
    def do_GET(s):
        u = urllib.parse.urlparse(s.path); q = urllib.parse.parse_qs(u.query)
        if u.path == '/__harness':
            w, h, tag = q['w'][0], q['h'][0], q['tag'][0]
            src = '/%s/?view=%s&tag=%s' % (DECK, q['v'][0], tag)
            if tag != 'shot': src += '&probe=1'
            for k in ('only', 'end', 'og'):
                if k in q: src += '&%s=%s' % (k, q[k][0])
            if 'hash' in q: src += '#' + q['hash'][0]
            return s._send(('<!doctype html><body style="margin:0"><iframe src="%s" style="border:0;width:%spx;height:%spx"></iframe>' % (src, w, h)).encode(), 'text/html')
        if u.path == '/%s/' % DECK and 'tag' in q:
            t = open(os.path.join(ROOT, DECK, 'index.html'), encoding='utf-8').read(); inj = ''
            if 'only' in q: inj += '<style>.slide:not(#%s){display:none!important}.scroll-nav{display:none!important}</style>' % q['only'][0]
            if 'probe' in q: inj += '<script>' + PROBE + '</script>'
            if 'og' in q: inj += '<style>.deck-ui,.progress,.keys-hint,.follow{display:none!important}</style>'
            if 'end' in q: inj += '<style>*{animation-delay:-30s!important}</style>'
            return s._send(t.replace('</head>', inj + '</head>', 1).encode(), 'text/html; charset=utf-8')
        return super().do_GET()
    def do_POST(s):
        d = s.rfile.read(int(s.headers['Content-Length']))
        tag = urllib.parse.parse_qs(urllib.parse.urlparse(s.path).query).get('tag', ['x'])[0]
        if d.strip():  # ignore empty re-posts; write atomically so readers never see a partial file
            tmp = os.path.join(OUT, '.%s.tmp' % tag); open(tmp, 'wb').write(d); os.replace(tmp, os.path.join(OUT, tag + '.json'))
        s.send_response(204); s.end_headers()
http.server.ThreadingHTTPServer(('127.0.0.1', PORT), H).serve_forever()
