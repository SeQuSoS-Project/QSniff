"""Build the repository lists (sampling frames) used by the study.
P: non-fork repositories with a qiskit* package in the QRepoAnalysis dataset (Upadhyay et al.)
E: members of the Qiskit ecosystem registry (github.com/Qiskit/ecosystem, snapshot at clone time)
T: forks labelled Education/Tutorials with a qiskit* package in the QRepoAnalysis dataset
"""
import sys, os, glob, tomllib, collections, re, json
import pandas as pd
qrepo, eco, out = sys.argv[1], sys.argv[2], sys.argv[3]
df = pd.read_parquet(os.path.join(qrepo, 'data/processed/rq1/repos.parquet')).drop_duplicates('repo_id')
pk = df.packages.apply(lambda x: [str(p).lower() for p in x] if x is not None else [])
df['isq'] = pk.apply(lambda l: any(p.startswith('qiskit') or p == 'ibmquantumexperience' for p in l))
P = df[df.isq & ~df.is_fork].copy()
T = df[df.isq & df.is_fork & (df.category == 'Education/Tutorials')].copy()
print('P:', len(P), '| T (edu forks):', len(T))
print('T parents (top 25):')
vc = T.parent_repo.value_counts()
for k, v in vc.head(25).items(): print(f'   {v:5d}  {k}')
print('T distinct parents:', vc.size, '| parents with >=20 forks:', int((vc >= 20).sum()), 'covering', int(vc[vc >= 20].sum()))
print('T created_year:', T.created_year.astype(str).value_counts().sort_index().to_dict())
print('all qiskit forks by category:', df[df.isq & df.is_fork].category.value_counts().to_dict())
# ecosystem
rows = []
for f in sorted(glob.glob(os.path.join(eco, 'resources/members/*.toml'))):
    d = tomllib.load(open(f, 'rb'))
    url = (d.get('github') or {}).get('url') or d.get('url') or ''
    m = re.match(r'https?://github\.com/([^/]+)/([^/#?]+)', url)
    rows.append(dict(name=d.get('name'), repo_id=(m.group(1) + '/' + re.sub(r'\.git$', '', m.group(2))) if m else None,
                     status=d.get('status'), category=d.get('category'), created=str(d.get('created_at')),
                     last_commit=str((d.get('github') or {}).get('last_commit')),
                     dependents=(d.get('github') or {}).get('total_dependent_repositories')))
E = pd.DataFrame(rows)
print('E members:', len(E), '| with github repo:', int(E.repo_id.notna().sum()), '| status:', E.status.value_counts(dropna=False).to_dict())
print('E category:', E.category.value_counts(dropna=False).to_dict())
print('E last_commit year:', E.last_commit.str[:4].value_counts().sort_index().to_dict())
E = E.dropna(subset=['repo_id']).drop_duplicates('repo_id')
low = lambda s: s.str.lower()
ov = set(low(P.repo_id)) & set(low(E.repo_id))
print('overlap P∩E:', len(ov))
os.makedirs(out, exist_ok=True)
P[['repo_id','created_at','updated_at','category','stargazers_count','size','owner_type']].to_csv(os.path.join(out,'P.csv'), index=False)
T[['repo_id','parent_repo','created_at','updated_at','size']].to_csv(os.path.join(out,'T.csv'), index=False)
E.to_csv(os.path.join(out,'E.csv'), index=False)
