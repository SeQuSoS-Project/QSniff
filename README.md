# QSniff

This repository contains the replication package of the paper *Security Smells in Quantum Programs:
A Catalogue and an Exploratory Study of Qiskit Code*. It holds QSniff, the detector for the six
security smells of the paper, with its unit tests. The repository lists with the commits that were
analysed; the scripts that collect the corpus and compute the numbers; and the aggregated results.
The source files that were collected from the repositories are not included, and the files and
lines of the credentials that were found are withheld.

## How to cite

The replication package is free to use and to modify. However, you must add reference [1] in case
of any publication/production/execution/etc.

[1] B. Rahman, M. Haghparast, T. Mikkonen, "Security Smells in Quantum Programs: A Catalogue and an
Exploratory Study of Qiskit Code," manuscript submitted to the 4th International Workshop on the
Art, Science, and Engineering of Quantum Programming (QP 2027), 2026. To be updated after
publication.

## Directory Structure

The files are organized by their role in the study: scripts, tests, repository lists, input data,
documentation and results. The scripts expect this relative directory structure.

```text
QSniff/
├── LICENSE                                (Apache License 2.0)
├── README.md
├── .gitignore                             (keeps the corpus and the unredacted output out of the repository)
├── scripts/
│   ├── detect.py                          (QSniff 2.0, the detector for SSQ1 to SSQ6; frozen on 30 November 2026)
│   ├── advisories.py                      (the security bulletins for the Qiskit SDK with their affected releases; frozen with the detector)
│   ├── build_frames.py                    (builds the lists P, E and T from the two public sources)
│   ├── pypi_dependents.py                 (finds the PyPI projects whose latest release declares a Qiskit requirement)
│   ├── build_list_N.py                    (builds the held-out list N from these projects)
│   ├── funnels.py                         (counts what each selection step leaves; writes data/funnel.json)
│   ├── parent_blobs.py                    (lists the object ids in the history of a tutorial repository; needed for list T)
│   ├── harvest.py                         (collects .py files, notebooks and dependency manifests from the listed repositories)
│   ├── fetch_advisories.py                (downloads the advisories that PyPI attaches to each release of a package)
│   ├── file_dates.py                      (date of the last commit that changed each file with a credential finding)
│   ├── account_files.py                   (counts committed account files at the analysed commits)
│   ├── sample_v2.py                       (draws the inspection sample with a fixed seed; prints masked context)
│   ├── make_sheets.py                     (writes the private working sheets of the inspection)
│   ├── analyse.py                         (recomputes every number of the paper from the detector output)
│   ├── analyse_tex.py                     (writes the LaTeX macros and table bodies; called by analyse.py)
│   ├── fig_credentials.py                 (writes Figure 3 as TikZ)
│   ├── check_independent.py               (recomputes 51 headline numbers with separate code and compares)
│   ├── lintq_token_query.py               (recounts the stored output of LintQ's token query)
│   ├── derivation.py                      (writes docs/catalogue_derivation.md from the bulletin table)
│   └── export_public.py                   (produces the redacted files in results/)
├── tests/
│   └── test_detect.py                     (19 unit tests of the detector)
├── lists/
│   ├── PE.tsv                             (540 rows; lists P and E: 315 repositories on P only, 201 on E only, 24 on both)
│   ├── T.tsv                              (1,195 rows; list T, education and tutorial forks with their parent)
│   ├── T_parents.txt                      (31 rows; the parent repositories of list T)
│   └── N.tsv                              (350 rows; the held-out list N)
├── data/
│   ├── funnel.json                        (what each selection step of the lists P, T and N leaves)
│   ├── list_P_categories.csv              (339 rows; the category of each repository of list P in its source dataset)
│   ├── qiskit_releases.json               (212 releases of the qiskit package with their upload dates)
│   ├── terra_releases.json                (73 releases of the qiskit-terra package with their upload dates)
│   ├── advisories/
│   │   ├── qiskit.json                    (212 releases; the advisories that PyPI attached to each on 30 November 2026)
│   │   ├── qiskit-terra.json              (73 releases)
│   │   ├── qiskit-ibm-runtime.json        (89 releases)
│   │   └── amazon-braket-sdk.json         (345 releases)
│   └── pypi/
│       ├── index_names_2026-11-30.txt.gz  (953,392 rows; the project names of the PyPI index on 30 November 2026)
│       ├── candidates.jsonl.gz            (9,567 rows; the candidate projects with their declared requirements)
│       ├── dependents.tsv                 (660 rows; the projects whose latest release declares a Qiskit requirement)
│       └── list_N.json                    (the 350 new repositories and the 102 already on P or E, with their packages)
├── docs/
│   ├── catalogue_derivation.md            (every advisory with the condition under which a program reaches the flaw; CWE mapping)
│   └── detector_frozen.sha256             (SHA-256 of detect.py and advisories.py, with the date of the freeze)
├── results/
│   ├── repositories.tsv                   (2,085 rows; every listed repository with its status and the commit that was analysed)
│   ├── findings_public.jsonl              (1,207 rows; every finding of the detector, without the location where the file holds a credential)
│   ├── labels_public.csv                  (427 rows; the inspection labels, with the same redaction)
│   ├── account_files_public.json          (counts of committed account files)
│   └── analysis.json                      (all aggregated numbers of the paper)
└── corpus/, out/, validation/, ...        (created when the scripts run; not in the repository)
```

## Where each part of the paper comes from

Table and figure numbers are those of the submitted manuscript.

| In the paper | File |
|---|---|
| Table 1, the six smells and their exposure indicators | `docs/catalogue_derivation.md`; the rules are in `scripts/detect.py` |
| Catalogue, the advisories behind the smells | `scripts/advisories.py`, `data/advisories/`, `docs/catalogue_derivation.md` |
| Detection, the detector and the date of its freeze | `scripts/detect.py`, `tests/test_detect.py`, `docs/detector_frozen.sha256` |
| Study design, lists P, E and T | `lists/PE.tsv`, `lists/T.tsv`, `lists/T_parents.txt`; `data/funnel.json` (keys `P`, `T`) |
| Study design, held-out list N | `lists/N.tsv`, `data/pypi/`; `data/funnel.json` (key `N`) |
| Table 2, corpus | `results/repositories.tsv`; `results/analysis.json` (key `corpus`) |
| Study design, inspection of 427 findings | `results/labels_public.csv`; `results/analysis.json` (key `validation`) |
| Table 3, findings and repositories per smell | `results/findings_public.jsonl`; `results/analysis.json` (keys `reported`, `prevalence`, `conditional`) |
| RQ1, loader calls and the origin of the loaded data | `results/analysis.json` (key `loaders`) |
| RQ1, install commands and version constraints | `data/qiskit_releases.json`, `data/terra_releases.json`, `data/advisories/`; `results/analysis.json` (keys `installs`, `deps`) |
| RQ1, the two candidate smells | `results/analysis.json` (key `QS4`); rows with `smell` = QS4 or QS5 in `findings_public.jsonl` |
| RQ1, teaching material | `data/list_P_categories.csv`; `results/analysis.json` (keys `teaching`, `T`) |
| Figure 3 and RQ2, call sites by account interface | `results/analysis.json` (key `auth`) |
| RQ2, hard-coded credentials and their copies | `results/analysis.json` (keys `QS1`, `QS2`, `copies`) |
| RQ2, what SSQ1 misses | `results/analysis.json` (keys `sweep`, `account_files`, `ds_other`); `results/account_files_public.json` |
| RQ2, comparison with LintQ | `scripts/lintq_token_query.py`; `results/analysis.json` (keys `lintq`, `writers`) |
| Table 4 and RQ3, Bandit and detect-secrets | `results/analysis.json` (keys `baseline`, `baseline_qs1_form`, `bandit`, `detect_secrets`) |

## Reproducing the results

Run the commands from the repository root. They need Python 3.11 or later.

```
python3 -m pip install pytest packaging
python3 -m pytest -q tests/test_detect.py
```

runs the 19 unit tests of the detector and ends with `19 passed`. All credentials in the tests are
generated at run time and are fake.

```
sha256sum -c docs/detector_frozen.sha256
```

reports `OK` for `scripts/detect.py` and `scripts/advisories.py`. These two files were frozen on
30 November 2026, before list N was collected. The command also warns about one line that is not a
checksum; that line holds the date of the freeze.

```
mkdir -p rerun
python3 scripts/build_list_N.py data/pypi/dependents.tsv lists/PE.tsv rerun/list_N.json rerun/N.tsv
```

rebuilds list N from the stored PyPI data without network access. It ends with
`projects with a GitHub link: 484 | repositories: 452 | already on P or E: 102 | list N: 350`, and
`rerun/N.tsv` holds the same 350 rows as `lists/N.tsv` in a different order.

The numbers of the paper are computed from the corpus, which is not in the repository and has to
be collected again from GitHub. This needs git 2.40 or later, the Python packages `pyyaml`,
`pandas` and `pyarrow`, Bandit 1.9.4, detect-secrets 1.5.0, clones of the two source repositories
of the lists (see Data sources) and about 1.2 GB of disk space. Read the paragraph "Handling of
credentials" below before you start: the corpus contains the credentials that its sources contain.

```sh
# 1. development lists (needs clones of kriss-u/QRepoAnalysis-Paper and Qiskit/ecosystem)
python3 scripts/build_frames.py QREPO_CLONE ECOSYSTEM_CLONE frames/
#    lists/PE.tsv and lists/T.tsv are the lists derived from these frames on 13 November 2026

# 2. object ids of the 31 tutorial repositories, then the corpus of the development lists
python3 scripts/parent_blobs.py lists/T_parents.txt parents/
python3 scripts/harvest.py --list lists/PE.tsv --out corpus --workers 8
python3 scripts/harvest.py --list lists/T.tsv  --out corpus --parents parents --workers 8

# 3. the corpus of the held-out list N (the list was collected only after the detector was frozen)
python3 scripts/harvest.py --list lists/N.tsv --out corpus --workers 8
#    lists/N.tsv is the list of 30 November 2026; to draw a list from today's PyPI index instead
#    (about 10,000 requests to PyPI):
#    curl -s -H 'Accept: application/vnd.pypi.simple.v1+json' https://pypi.org/simple/ -o rerun/simple_index.json
#    python3 scripts/pypi_dependents.py rerun/simple_index.json rerun
#    python3 scripts/build_list_N.py rerun/dependents.tsv lists/PE.tsv rerun/list_N.json rerun/N.tsv

# 4. run the detector over the whole corpus (a few minutes); use -I when Python reads downloaded files
python3 -I scripts/detect.py corpus out

# 5. baselines on the same Python text
mkdir -p out/base
(cd out && bandit -r synth -f json -o base/bandit.json -q --exit-zero)
(cd out && detect-secrets -c 2 scan --all-files -n synth > base/ds.json)

# 6. commit dates of files with a credential finding; committed account files
python3 -I scripts/file_dates.py corpus out tmp_hist
python3 -I scripts/account_files.py corpus out/account_files.jsonl --tmp tmp_acct --workers 6

# 7. inspection labels; analyse.py reads them from validation/labels_v2.csv
mkdir -p validation
cp results/labels_public.csv validation/labels_v2.csv

# 8. numbers, tables, figure, consistency check
python3 scripts/funnels.py QREPO_CLONE data lists
python3 -I scripts/analyse.py corpus out paper validation
python3 -I scripts/fig_credentials.py out paper
python3 -I scripts/check_independent.py out paper validation/labels_v2.csv
```

`analyse.py` writes `out/analysis.json` and, into `paper/`, the LaTeX macros and table bodies of the
paper. Step 7 gives it our labels: the three rejected findings keep their location in
`labels_public.csv`, and the other label rows are needed only as counts. On the corpus that we
analysed, the result is `results/analysis.json` without a difference. `check_independent.py`
recomputes 51 headline numbers with code that shares nothing with `analyse.py` and ends with
`all consistent`.

To rebuild the corpus at the commits we analysed, add `--pinned results/repositories.tsv` to every
`harvest.py` call. The script then fetches the recorded commit of each repository instead of
today's head.

QSniff can also be tried on a single file:

```python
import sys
sys.path.insert(0, "scripts")
from detect import analyse_file

status, findings, _ = analyse_file(open("my_program.py").read(), "py", "my_program.py")
for f in findings:
    print(f["smell"], f["level"], "line", f["line"], f["api"], f.get("origin"))
```

A notebook is first reduced to its code cells and text outputs, as `harvest.py` stores it:

```python
import json
from harvest import slim_notebook

raw = json.dumps(slim_notebook(open("my_notebook.ipynb").read()))
status, findings, _ = analyse_file(raw, "ipynb", "my_notebook.ipynb")
```

The detector never prints or stores the value of a credential.

## Notes on the data

**Names of the smells.** The paper calls the six smells SSQ1 to SSQ6 (security smell in quantum
programs). The detector, its output and the scripts use the internal identifiers QS1 to QS6 for the
same six smells; QSn is SSQn. The identifiers were left as they are because the detector is frozen
and a renaming would change its fingerprint.

| Paper | Detector and data | Smell | CWE | Exposure indicator, counted separately |
|---|---|---|---|---|
| SSQ1 | QS1 | Hard-coded provider credential | 798 | call site that opens or stores an account |
| SSQ2 | QS2 | Credential in notebook output | 532, 312 | notebook with stored outputs |
| SSQ3 | QS3 | Deserialisation of data of uncontrolled origin | 502 | any call of the loaders; `RuntimeDecoder` applied to job data |
| SSQ4 | QS4 | Dynamically assembled OpenQASM | 74, 94 | any call that parses OpenQASM text |
| SSQ5 | QS5 | Weakened transport security | 295, 319 | none |
| SSQ6 | QS6 | SDK fixed to a release under advisory | 1395 | install command that leaves the version open |

**Lists.** The files in `lists/` have three tab-separated columns without a header: the list, the
repository and, for list T, the parent repository. List P holds the 339 non-fork repositories with
a Qiskit package in the dataset of Upadhyay et al., and list E the 225 members of the Qiskit
ecosystem registry on 13 November 2026; 24 repositories are on both. List T holds 1,195 forks that
the same dataset labels as education or tutorials; they have 31 parents, and only the files that do
not occur in the history of the parent are analysed. List N holds the 350 repositories of PyPI
projects that declare a Qiskit requirement and are on neither P nor E. `data/funnel.json` gives the
count after each selection step. For list N these are 953,392 project names in the index, 9,826
candidates by name (PyPI returned a record for 9,567 of them), 660 projects with a Qiskit
requirement, 484 with a GitHub link, 452 distinct repositories, and 350 after the 102 that are
already on P or E are removed.

**Development and held-out data.** The rules of the detector were written and corrected on lists P,
E and T. The detector was frozen on 30 November 2026 (`docs/detector_frozen.sha256`), and list N was
collected afterwards. The errors that the inspection found on list N were recorded and not
repaired: one fabricated literal reported as a credential, two calls of an unrelated
`save_account` function reported as weakened transport security, and five loader calls whose
caller-supplied origin was not recognised.

**Repositories.** `results/repositories.tsv` has one row per listed repository with the commit
that was analysed and its date. `status` takes these values:

| `status` | Meaning | Repositories |
|---|---|---|
| ok | collected | 1,938 |
| gone | not reachable at collection time (deleted, private or disabled) | 138 |
| parent_missing | fork of list T whose parent was not reachable | 8 |
| empty | repository without a commit | 1 |

**Findings.** `results/findings_public.jsonl` has one JSON object per finding. `smell` is QS1 to
QS6, and `level` is `smell` where the code meets the definition and `indicator` where it only shows
exposure. `stratum` is the list. `role` is `test` for test code, `docs` for notebooks and for files
in documentation, tutorial or example folders, and `src` otherwise.

| `smell` | `level` = smell | `level` = indicator |
|---|---|---|
| QS1 | 97 | |
| QS2 | 7 | |
| QS3 | 245 | 554 |
| QS4 | 94 | |
| QS5 | 3 | |
| QS6 | 37 | 170 |

The indicators of SSQ1, SSQ2 and SSQ4 (call sites, notebooks with outputs, parse calls) are counts
in `results/analysis.json` and are not rows of this file. In 153 rows `redacted` is set, and the
repository, path, object id and line are removed. These are the 96 QS1 and 7 QS2 findings that the
inspection did not reject and 50 QS3 and QS6 findings in the same files. The three findings that
the inspection rejected (one QS1, two QS5) are still in the file with their location. They are the
rows of `labels_public.csv` with `author_label` = FP, and `analyse.py` removes them before it
counts.

**Inspection labels.** `results/labels_public.csv` has one row per inspected finding: 255 from the
development lists and 172 from list N. The values are TP (correct), FP (incorrect) and ? (cannot
tell from the code); for loader calls `origin` states where the loaded data comes from (`caller`,
`literal`, `memory` or `unresolved`). `label` and `origin` are the first-pass labels, in which long 
string literals were masked. The first author checked all 427 first-pass labels against the code. 
Second author and Third author had reviewed, verified, and cross-checked the final labels. `author_label` 
and `author_origin` hold the labels after these checks.They are the same as the first-pass labels 
in all 427 rows, because no label was changed.

**Advisories.** `scripts/advisories.py` lists the seven security bulletins that IBM published for
the Qiskit SDK up to 30 November 2026, with the releases each one affects.
`data/advisories/` holds what PyPI attached to every release of four packages on the same day.
`docs/catalogue_derivation.md` states for each advisory what a program must do to reach the flaw,
and which smell or indicator follows from it.

**Handling of credentials.**

* The collected corpus contains whatever its public sources contain, including hard-coded tokens
  and keys. Keep it private and delete it when the work is done.
* `detect.py` never writes a credential value. A literal is reduced to its class, its length and a
  keyed hash whose key exists only in memory, so hashes cannot be compared across runs.
* `account_files.py` reads account files in memory and records counts per format only.
* `sample_v2.py` and `make_sheets.py` replace every long literal before they print or write an
  excerpt.
* No token or key was tested against a provider.
* `out/findings.jsonl`, `out/synth/`, `out/account_files.jsonl`, `validation/` and the sheets that
  `make_sheets.py` writes point to files with credentials and must not be published. Use
  `export_public.py` for anything that leaves your machine. The `.gitignore` of this repository
  excludes these paths.
* The repository lists and the detector are enough to locate the credentials again. We publish
  them because the study could not be verified otherwise and because anyone can make the same
  search with a regular expression. The files and lines themselves are withheld.

## Known limits

1. The corpus is not part of the package. A rebuild depends on GitHub as it is on that day: 138 of
   the 2,085 listed repositories were already unreachable when we collected them, a recorded commit
   can disappear after a forced push, and for list T the files of a fork are compared with the
   history of its parent as it is on the day of the rebuild.
2. The redacted rows of `findings_public.jsonl` name no repository. The numbers of repositories
   with SSQ1 or SSQ2 can therefore be read from `analysis.json` but cannot be recounted from the
   public result files alone.
3. The PyPI index changes daily. `pypi_dependents.py` run today finds a different set of projects
   than on 30 November 2026; `data/pypi/` holds the names and records of that day.
4. The bulletin table in `advisories.py` ends on 30 November 2026. It is part of the frozen
   detector and is not updated.
5. The detector analyses one file at a time and ignores the order of statements. It decides the
   origin of loaded data per function and does not follow loaders that are reached through
   wrappers. On list N, 5 of 30 sampled loader calls at indicator level loaded caller-supplied
   data, so the SSQ3 counts are lower bounds within the loader calls.
6. The inspection labels are first-pass labels, the authors checked with
   the labels in view. The package holds no blind second rating. `sample_v2.py` draws the
   inspection sample with a fixed seed, but for the development lists it carries over the findings
   of an earlier inspection round from a label file that holds credential locations and is not
   published. Run from scratch, it draws a different sample for these lists; `labels_public.csv`
   records which findings were inspected.
7. The study covers Qiskit only and the head of the default branch of each repository. Whether any
   credential that was found is valid is not known, because none was tested.

## Data sources

The dataset of Upadhyay et al. (https://github.com/kriss-u/QRepoAnalysis-Paper) for lists P and T
and for the category labels in `data/list_P_categories.csv`; the Qiskit ecosystem registry
(https://github.com/Qiskit/ecosystem) for list E; the Python Package Index (https://pypi.org) for
project names, declared requirements, release dates and the advisories attached to releases, which
PyPI takes from the PyPA advisory database and OSV (https://osv.dev); the security bulletins of IBM
(https://www.ibm.com/support/pages/node/ followed by the numbers in `scripts/advisories.py`); the
artefact of LintQ (https://github.com/sola-st/LintQ, revision 481ca24); and the public repositories
on GitHub that the lists name. The repository names, category labels, advisory identifiers and
summaries in the data files come from these sources and remain under their terms of use.

## Acknowledgements

This work has been supported by the Business Finland through project SeQuSoS (Grant No. 112/31/2024), and Research Council of Finland through project Profi 8 - qSIME (Grants No. 365343).

## Contributors
- Badhon Rahman ([@BadhonRahman01](https://github.com/BadhonRahman01)), University of Jyväskylä
- Majid Haghparast ([@MajidHaghparast](https://github.com/MajidHaghparast)), University of Jyväskylä
- Tommi Mikkonen ([@tommimikkonen](https://github.com/tommimikkonen)), University of Jyväskylä

## Contact
- Badhon Rahman <badhon.b.rahman@jyu.fi> (corresponding author)
- Majid Haghparast <majid.m.haghparast@jyu.fi>
