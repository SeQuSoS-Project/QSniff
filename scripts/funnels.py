#!/usr/bin/env python3
"""Record how the repository lists were selected (the numbers quoted in the study design).

Usage: funnels.py QREPO_DATASET_DIR DATA_DIR LISTS_DIR
  QREPO_DATASET_DIR: clone of github.com/kriss-u/QRepoAnalysis-Paper (for lists P and T)
  DATA_DIR:          data/ of this package (data/pypi/* for list N); the result is written to DATA_DIR/funnel.json
"""
import csv, json, os, re, sys
import pandas as pd

qrepo, data, lists = sys.argv[1], sys.argv[2], sys.argv[3]
df = pd.read_parquet(os.path.join(qrepo, 'data/processed/rq1/repos.parquet'))
rows = len(df)
df = df.drop_duplicates('repo_id')
pk = df.packages.apply(lambda x: [str(p).lower() for p in x] if x is not None else [])
isq = pk.apply(lambda l: any(p.startswith('qiskit') or p == 'ibmquantumexperience' for p in l))
P = df[isq & ~df.is_fork]
out = dict(P=dict(dataset_rows=rows, dataset_repositories=len(df), non_fork=int((~df.is_fork).sum()),
                  non_fork_with_qiskit_package=len(P), newest_created=str(df.created_at.max())[:10],
                  categories=P.category.fillna('').value_counts().to_dict()),
           T=dict(forks_with_qiskit_package=int((isq & df.is_fork).sum()),
                  of_these_education=int((isq & df.is_fork & (df.category == 'Education/Tutorials')).sum())))
idx = json.load(open(os.path.join(data, 'pypi/simple_index_2026-11-30.json')))
norm = lambda n: re.sub(r'[-_.]+', '-', n).lower()
names = {norm(p['name']) for p in idx['projects']}
cand = [json.loads(l) for l in open(os.path.join(data, 'pypi/candidates.jsonl'))]
dep = list(csv.DictReader(open(os.path.join(data, 'pypi/dependents.tsv')), delimiter='\t'))
ln = json.load(open(os.path.join(data, 'pypi/list_N.json')))
new = ln['new']
stems = re.compile(r'qiskit|quantum|qubit|qasm|qaoa|vqe|qpu|qml|qudit|qsim|braket|cirq|pennylane|tket|qnn|qkd|qec|qsvm|qgan|qrng|^q[a-z]')
out['N'] = dict(index_date='2026-11-30', index_projects=len(names), last_serial=idx.get('meta', {}).get('_last-serial'),
                name_candidates=sum(1 for n in names if stems.search(n)), candidates_found=len(cand),
                with_qiskit_requirement=len(dep), unconditional=sum(1 for r in dep if r['required'] == 'yes'),
                with_github_link=sum(1 for r in dep if r['repository']), distinct_repositories=len(ln['new']) + len(ln['known']),
                already_on_P_or_E=len(ln['known']), new=len(ln['new']),
                new_first_upload_after_2024_10_15=sum(1 for r in new if (r.get('first') or '') > '2024-10-15'),
                new_first_upload_after_2025_07_01=sum(1 for r in new if (r.get('first') or '') >= '2025-07-01'),
                new_first_upload_2026=sum(1 for r in new if (r.get('first') or '')[:4] == '2026'),
                new_qiskit_only_as_extra=sum(1 for r in new if not r.get('required')))
json.dump(out, open(os.path.join(data, 'funnel.json'), 'w'), indent=1)
print(json.dumps(out, indent=1))
