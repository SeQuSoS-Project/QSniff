#!/usr/bin/env python3
"""Export the parts of the results that can be published.

Usage: export_public.py CORPUS_DIR OUT_DIR LABELS_CSV DEST_DIR
Writes  DEST_DIR/repositories.tsv         list, repository, status, analysed commit and its date
        DEST_DIR/findings_public.jsonl    all findings of both levels; for every file that holds a credential
                                          finding the repository, path, blob and line are removed from ALL of
                                          its findings
        DEST_DIR/labels_public.csv        inspection labels with the same redaction and without excerpts
        DEST_DIR/account_files_public.json  counts of committed account files (no repository, no path)
The locations of credentials are therefore not part of the published data.
"""
import collections, csv, json, os, sys
corpus, out, labels, dest = sys.argv[1:5]
os.makedirs(dest, exist_ok=True)
with open(os.path.join(dest, 'repositories.tsv'), 'w') as fh:
    fh.write('list\trepository\tparent\tstatus\tcommit\tcommit_date\n')
    for l in open(os.path.join(corpus, 'manifest.jsonl')):
        d = json.loads(l)
        fh.write('\t'.join([d['stratum'], d['repo_id'], d.get('parent') or '', d['status'], d.get('head') or '',
                            d.get('head_date') or '']) + '\n')
F = [json.loads(l) for l in open(os.path.join(out, 'findings.jsonl'))]
rows = list(csv.DictReader(open(labels, encoding='utf-8')))
# findings that the inspection rejected are not credentials; their location stays, so that the analysis can
# remove them again
rejected = {(r['repo_id'], r['path'], int(r['line']), r['smell'], r['subtype']) for r in rows
            if ((r.get('author_label') or '').strip() or r['label']).strip().upper() == 'FP'}
secret_files = {(f['repo_id'], f['path']) for f in F if f['smell'] in ('QS1', 'QS2')
                and (f['repo_id'], f['path'], f['line'], f['smell'], f['subtype']) not in rejected}
DROP = ('repo_id', 'path', 'blob', 'line', 'end_line', 'cell', 'tag', 'lit_lines', 'length')
n = 0
with open(os.path.join(dest, 'findings_public.jsonl'), 'w') as fh:
    for f in F:
        if (f['repo_id'], f['path']) in secret_files:
            f = {k: v for k, v in f.items() if k not in DROP}
            if str(f.get('api', '')).startswith('assign:'):
                f['api'] = 'assign'               # the variable name could be searched for
            f['redacted'] = True
            n += 1
        else:
            f = {k: v for k, v in f.items() if k not in ('tag', 'lit_lines')}
        fh.write(json.dumps(f) + '\n')
cols = ['vid', 'group', 'smell', 'subtype', 'level', 'stratum', 'role', 'kind', 'repo_id', 'path', 'line', 'api', 'label', 'origin',
        'author_label', 'author_origin', 'note']
with open(os.path.join(dest, 'labels_public.csv'), 'w', newline='', encoding='utf-8') as fh:
    w = csv.writer(fh)
    w.writerow(cols)
    for r in rows:
        if (r['repo_id'], r['path']) in secret_files:
            r = dict(r, repo_id='', path='', line='', api=r['api'].split(':')[0] if r['api'].startswith('assign:') else r['api'])
        w.writerow([r.get(c, '') for c in cols])
p = os.path.join(out, 'account_files.jsonl')
if os.path.exists(p):
    c = collections.Counter()
    for l in open(p):
        r = json.loads(l)
        c['repositories_scanned'] += r['status'] == 'ok'
        for x in r['files']:
            c['files'] += 1
            c['files_' + x['kind']] += 1
            c['template_named'] += bool(x['template'])
            c['with_current_format_key'] += bool(x.get('ibm_cloud'))
            c['with_classic_format_token'] += bool(x.get('ibm_legacy'))
    json.dump(dict(c), open(os.path.join(dest, 'account_files_public.json'), 'w'), indent=1, sort_keys=True)
print('findings:', len(F), '| redacted:', n, '| files with a credential finding:', len(secret_files), '| labels:', len(rows))
