#!/usr/bin/env python3
"""Download, for every release of a set of PyPI packages, the advisories that the PyPI JSON API attaches to it.

Usage: fetch_advisories.py OUT_DIR PACKAGE [PACKAGE ...]
Writes OUT_DIR/<package>.json: {"fetched": ISO date, "releases": {version: {"upload": date, "vulns": [ids]}},
                                "advisories": {id: {"aliases": [...], "summary": ..., "fixed_in": [...], "link": ...}}}
The API is the one pip-audit uses; its data come from the PyPA advisory database and OSV.
"""
import concurrent.futures as cf, datetime, json, os, sys, urllib.request

out = sys.argv[1]
os.makedirs(out, exist_ok=True)


def get(url):
    for _ in range(3):
        try:
            with urllib.request.urlopen(url, timeout=40) as r:
                return json.load(r)
        except Exception as e:      # retry on transient errors
            err = e
    return {'error': str(err)}


for pkg in sys.argv[2:]:
    top = get(f'https://pypi.org/pypi/{pkg}/json')
    versions = sorted(top.get('releases', {}))
    rel, adv = {}, {}

    def one(v):
        d = get(f'https://pypi.org/pypi/{pkg}/{v}/json')
        files = d.get('urls') or []
        up = min((f['upload_time'][:10] for f in files), default=None)
        return v, up, d.get('vulnerabilities') or [], bool(files) and all(f.get('yanked') for f in files)

    with cf.ThreadPoolExecutor(8) as ex:
        for v, up, vulns, yanked in ex.map(one, versions):
            rel[v] = dict(upload=up, vulns=sorted(x['id'] for x in vulns), yanked=yanked)
            for x in vulns:
                adv.setdefault(x['id'], dict(aliases=x.get('aliases'), summary=x.get('summary'), details=(x.get('details') or '')[:600],
                                             fixed_in=x.get('fixed_in'), link=x.get('link'), withdrawn=x.get('withdrawn')))
    json.dump(dict(fetched=datetime.date.today().isoformat(), package=pkg, releases=rel, advisories=adv),
              open(os.path.join(out, pkg + '.json'), 'w'), indent=1, sort_keys=True)
    print(pkg, 'releases', len(rel), 'advisories', len(adv))
