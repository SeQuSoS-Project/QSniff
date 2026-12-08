#!/usr/bin/env python3
"""Build the held-out list N from the PyPI projects that declare a Qiskit requirement.

Usage: build_list_N.py DEPENDENTS_TSV PE_TSV OUT_JSON OUT_TSV
  DEPENDENTS_TSV  written by pypi_dependents.py (one row per PyPI project with a Qiskit requirement)
  PE_TSV          lists/PE.tsv, the repositories already on lists P and E
Writes OUT_JSON (new and known repositories with their packages and upload dates) and OUT_TSV (list N in the
format that harvest.py reads). A repository is identified by the first GitHub link of the project; several
projects may share one repository. Comparison with lists P and E ignores case.
"""
import csv, json, sys

dep, pe, out_json, out_tsv = sys.argv[1:5]
known = {l.rstrip('\n').split('\t')[1].lower() for l in open(pe) if l.strip()}
repos = {}
for r in csv.DictReader(open(dep), delimiter='\t'):
    if not r['repository']:
        continue
    k = r['repository'].lower()
    d = repos.setdefault(k, dict(repo=r['repository'], pkgs=[], first=None, last=None, required=False))
    d['pkgs'].append(r['package'])
    if r['first_upload']:
        d['first'] = min(d['first'] or r['first_upload'], r['first_upload'])
    if r['last_upload']:
        d['last'] = max(d['last'] or r['last_upload'], r['last_upload'])
    d['required'] = d['required'] or r['required'] == 'yes'
new = [d for k, d in sorted(repos.items()) if k not in known]
old = [d['repo'] for k, d in sorted(repos.items()) if k in known]
json.dump(dict(new=new, known=old), open(out_json, 'w'), indent=0)
with open(out_tsv, 'w') as fh:
    for d in new:
        fh.write(f"N\t{d['repo']}\t\n")
print('projects with a GitHub link:', sum(len(d['pkgs']) for d in repos.values()), '| repositories:', len(repos),
      '| already on P or E:', len(old), '| list N:', len(new))
