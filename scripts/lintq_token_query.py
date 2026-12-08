#!/usr/bin/env python3
"""Recount the stored output of LintQ's unreported token query (rule ql-token-leakage).

Usage: lintq_token_query.py LINTQ_CLONE
LINTQ_CLONE is a checkout of https://github.com/sola-st/LintQ (we used revision 481ca24).
Reads  data/analysis_results/exp_v08/codeql_2024-03-01_08-43-53/data.sarif  and
       data/pre_computed_lintq_stats.csv  (one row per program with the API calls LintQ recorded).
Prints counts only.
"""
import ast, collections, csv, json, os, sys
csv.field_size_limit(10 ** 9)
root = sys.argv[1]
sarif = json.load(open(os.path.join(root, 'data/analysis_results/exp_v08/codeql_2024-03-01_08-43-53/data.sarif')))
hits = collections.Counter()
for run in sarif['runs']:
    for r in run['results']:
        if r.get('ruleId') == 'ql-token-leakage':
            uri = r['locations'][0]['physicalLocation']['artifactLocation']['uri']
            hits[os.path.basename(uri)] += 1
rows = list(csv.DictReader(open(os.path.join(root, 'data/pre_computed_lintq_stats.csv'))))
writers = set()
for r in rows:
    calls = r.get('api_calls') or ''
    if 'save_account' in calls or 'enable_account' in calls:
        writers.add(os.path.basename(r['file_name']))
flagged = set(hits)
print('programs in the dataset:', len(rows))
print('warnings of ql-token-leakage:', sum(hits.values()), 'in', len(flagged), 'programs')
print('programs that call save_account or enable_account:', len(writers))
print('... of which flagged:', len(writers & flagged))
