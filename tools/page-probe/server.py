"""Static server for a site root that can inject probe.js into any HTML page.
Usage: python3 server.py PORT ROOT OUT_DIR
  GET  /__harness?path=/news/&w=390&h=844&tag=m390   -> an iframe of exactly w x h showing path with the probe injected
  GET  <page>?__probe=TAG                             -> the page with probe.js injected first thing in <head>
  POST /__report?tag=TAG                              -> saves OUT_DIR/TAG.json (atomic; empty bodies ignored)"""
import http.server, sys, os, urllib.parse, html
PORT, ROOT, OUT = int(sys.argv[1]), sys.argv[2], sys.argv[3]
PROBE = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'probe.js'), encoding='utf-8').read()
class H(http.server.SimpleHTTPRequestHandler):
    def __init__(s, *a, **k): super().__init__(*a, directory=ROOT, **k)
    def log_message(s, *a): pass
    def _send(s, b, ct):
        s.send_response(200); s.send_header('Content-Type', ct); s.send_header('Content-Length', str(len(b))); s.end_headers(); s.wfile.write(b)
    def do_GET(s):
        u = urllib.parse.urlparse(s.path); q = urllib.parse.parse_qs(u.query)
        if u.path == '/__harness':
            path, w, h, tag = q['path'][0], q['w'][0], q['h'][0], q['tag'][0]
            path, _, frag = path.partition('#')          # keep any #hash after the query
            sep = '&' if '?' in path else '?'
            src = html.escape('%s%s__probe=%s%s' % (path, sep, tag, '#' + frag if frag else ''))
            return s._send(('<!doctype html><body style="margin:0"><iframe src="%s" style="border:0;width:%spx;height:%spx"></iframe>' % (src, w, h)).encode(), 'text/html')
        if u.path.startswith('/__tool/'):       # files shipped with the tool (og-card.html)
            fs = os.path.join(os.path.dirname(os.path.abspath(__file__)), os.path.basename(u.path))
            return s._send(open(fs, 'rb').read(), 'text/html; charset=utf-8')
        if '__probe' in q:
            fs = os.path.join(ROOT, u.path.lstrip('/'))
            if os.path.isdir(fs): fs = os.path.join(fs, 'index.html')
            t = open(fs, encoding='utf-8').read()
            i = t.find('<head>')
            inj = '<script>' + PROBE + '</script>'
            t = t[:i + 6] + inj + t[i + 6:] if i >= 0 else inj + t
            return s._send(t.encode(), 'text/html; charset=utf-8')
        return super().do_GET()
    def do_POST(s):
        d = s.rfile.read(int(s.headers['Content-Length']))
        tag = urllib.parse.parse_qs(urllib.parse.urlparse(s.path).query).get('tag', ['x'])[0]
        if d.strip():
            tmp = os.path.join(OUT, '.%s.tmp' % tag); open(tmp, 'wb').write(d); os.replace(tmp, os.path.join(OUT, tag + '.json'))
        s.send_response(204); s.end_headers()
http.server.ThreadingHTTPServer(('127.0.0.1', PORT), H).serve_forever()
