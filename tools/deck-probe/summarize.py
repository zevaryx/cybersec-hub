import json, sys, glob, os
bad = 0
for f in sorted(glob.glob(os.path.join(sys.argv[1], '*.json'))):
    tag = os.path.basename(f)[:-5]; probs = []
    try: r = json.load(open(f))
    except ValueError: print('%-10s NO DATA (empty or partial report)' % tag); bad += 1; continue
    for e in r.get('errors', []): probs.append('JS error: ' + e)
    if r.get('docOverX', 0) > 0: probs.append('page scrolls sideways by %dpx' % r['docOverX'])
    for s in r.get('slides', []):
        for k in ('over', 'overX', 'slideOver'):
            if s.get(k, 0) > 0: probs.append('%s %s=%dpx' % (s['id'], k, s[k]))
        if s.get('wide'): probs.append('%s too wide: %s' % (s['id'], ', '.join(s['wide'])))
    print('%-10s %s' % (tag, 'clean' if not probs else 'PROBLEMS'))
    for p in probs: print('    ' + p)
    bad += len(probs)
sys.exit(1 if bad else 0)
