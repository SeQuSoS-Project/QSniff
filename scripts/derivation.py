#!/usr/bin/env python3
"""Write docs/catalogue_derivation.md: every advisory that was considered, the condition under which a program
reaches the flaw, the smell or indicator that follows from it, and the candidates that were dropped.

Usage: derivation.py DEST_FILE
The ranges of the Qiskit SDK bulletins are taken from advisories.py, so the document cannot drift from the
table that the detector uses.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import advisories

REACH = {
    'CVE-2025-1403': ('calls `qpy.load` on a file or bytes that it did not write itself', 'SSQ3 (`qpy.load`); indicator: any `qpy.load` call'),
    'CVE-2025-2000': ('calls `qpy.load` on a file or bytes that it did not write itself; the SDK is older than 1.4.2',
                      'SSQ3 (`qpy.load`); SSQ6 if the program pins such a release'),
    'CVE-2026-4870': ('parses OpenQASM 2 text that it did not write (`qasm2.load`, `qasm2.loads`, `QuantumCircuit.from_qasm_str`)',
                      'indicator: any call that parses OpenQASM text; SSQ4 where the text is assembled or altered by string operations'),
    'CVE-2026-19795': ('calls `qpy.load` on a file or bytes that it did not write itself', 'SSQ3 (`qpy.load`)'),
    'CVE-2026-116500': ('calls `qpy.load` on a file or bytes that it did not write itself', 'SSQ3 (`qpy.load`)'),
    'CVE-2026-116499': ('calls `qpy.load` on a file or bytes that it did not write itself; the SDK is older than 2.6.2',
                        'SSQ3 (`qpy.load`); SSQ6 if the program pins such a release'),
    'CVE-2026-116501': ('uses the C API of the SDK (`qk_circuit_inst_unitary`)', 'none: a Python program does not reach the C API (dropped)'),
}
EFFECT = {'dos': 'denial of service', 'code_execution': 'arbitrary code execution'}
COMP = {'qpy': 'QPY loader', 'qasm2': 'OpenQASM 2 parser', 'c_api': 'C API'}

L = []
A = L.append
A('# Derivation of the catalogue')
A('')
A('The six smells were derived from published advisories, from the threat model for the')
A('quantum-as-a-service pipeline, and from earlier smell catalogues. For every advisory the table states what a')
A('program must do for the flaw to be reachable. That condition, and not the advisory as such, defines the smell')
A('or the exposure indicator.')
A('')
A('SSQ1 to SSQ6 are the labels of the paper (security smell in quantum programs). The detector output and the scripts')
A('use the internal identifiers QS1 to QS6 for the same six smells.')
A('')
A(f'## Security bulletins for the Qiskit SDK (IBM), as of {advisories.LIST_DATE}')
A('')
A('Ranges are given in the numbering of the `qiskit` package on PyPI, lower bound inclusive, upper bound exclusive.')
A('Where a bulletin names the fixing release as the end of the affected range, the range is read as exclusive.')
A('Source of each row: `https://www.ibm.com/support/pages/node/<node>`.')
A('')
A('| CVE | Published | Component | Effect | Affected releases of `qiskit` | A program reaches the flaw if it ... | Smell or indicator |')
A('|---|---|---|---|---|---|---|')
for b in advisories.BULLETINS:
    rng = ', '.join(f'{lo} to <{hi}' for lo, hi in b['ranges'])
    if b['terra_from']:
        rng += f"; `qiskit-terra` from {b['terra_from']}"
    A(f"| {b['cve']} (node {b['node']}) | {b['published']} | {COMP[b['component']]} | {EFFECT[b['effect']]} | {rng} | "
      f"{REACH[b['cve']][0]} | {REACH[b['cve']][1]} |")
A('')
A('Consequence for SSQ6: every release with QPY support before 2.6.2 falls under one of the two code-execution')
A('bulletins (CVE-2025-2000 up to 1.4.1, CVE-2026-116499 from 1.4.2). The analysis therefore reports separately the')
A('pins and version constraints that already fall under the bulletin of March 2025.')
A('')
A('## Advisories for client packages of quantum providers')
A('')
A('| Advisory | Published | Package | Effect | Affected | A program reaches the flaw if it ... | Smell or indicator |')
A('|---|---|---|---|---|---|---|')
A('| CVE-2024-29032 (GHSA-x4x5-jv3x-9c7m) | 2024-03-20 | `qiskit-ibm-runtime` | arbitrary code execution in `RuntimeDecoder` | 0.1.0 to <0.21.2 | '
  'decodes JSON job data from outside with the runtime client | indicator: `RuntimeDecoder` call (counted, not a smell) |')
A('| GHSA-cq96-9974-v8hm | fixed in 0.11.1 (June 2023) | `qiskit-ibm-runtime` | `eval` in `Options._get_program_inputs` | 0.11.0 | '
  'passes options to the client in the affected release | none: no pattern in the program text besides the client version (not covered) |')
A('| CVE-2026-9291 (AWS bulletin 2026-036-AWS) | 2026-05-22 | `amazon-braket-sdk` | job results deserialised with pickle | 1.10.0 to <1.117.0 | '
  'reads job results from a bucket that others can write | ground for keeping the pickle family in SSQ3; the flaw itself is inside the SDK |')
A('')
A('## Smells that do not rest on an advisory')
A('')
A('* SSQ1 and SSQ2 (credential in program text, credential in a stored cell output): vendor guidance ("Never include your key in')
A('  source code, Python script, or notebook file") and the hard-coded-secret smell of earlier catalogues; the threat model (developer environment, authentication and submission).')
A('* SSQ5 (weakened transport security): threats at authentication and submission in the threat model, and the `verify` and `url` options of the SDK. No advisory.')
A('  It has no confirmed instance outside test code in this study and is kept as a candidate.')
A('')
A('## Selection criteria')
A('')
A('A candidate was kept if (a) it can be recognised in the text of a program or in the outputs stored with a notebook,')
A('(b) it involves an asset or an API of the quantum workflow (a provider credential, a circuit or result file, OpenQASM text,')
A('the SDK itself), and (c) it maps to a CWE entry.')
A('')
A('## Candidates that were dropped or changed')
A('')
A('| Candidate | Decision | Reason |')
A('|---|---|---|')
A('| Bulletin for the C API (CVE-2026-116501) | dropped | not reachable from a Python program; fails criterion (a) |')
A('| `eval`, `exec`, shell injection | dropped | generic Python patterns without a quantum asset; fail criterion (b); Bandit reports them |')
A('| Any call of a loader, whatever the origin of the data | demoted to an exposure indicator | `qpy.load` is the format the API reference recommends; the call alone is not avoidable and not a weakness |')
A('| Install command that leaves the version open | demoted to an exposure indicator | resolves to the newest and hence patched release; a reproducibility habit more than a weakness |')
A('| Any call that parses OpenQASM text | exposure indicator only | the parser advisory needs text from elsewhere; the call alone does not show that |')
A('| Proxy password in a `proxies` setting | moved from SSQ5 to SSQ1 | it is a hard-coded credential, not a transport weakness |')
A('| Pins of provider client packages under advisory (CVE-2024-29032, GHSA-cq96-9974-v8hm) | not covered | SSQ6 checks pins of `qiskit` and `qiskit-terra` only; an extension to client packages is future work |')
A('| Account identifiers such as instance names or resource names | dropped | they identify an account but do not authenticate; no CWE-798 case |')
A('| `torch.load` without `weights_only` on PyTorch 2.6 or newer | kept with a caveat | safe loading is the default since PyTorch 2.6; a static rule cannot see the installed release |')
A('')
A('## CWE mapping')
A('')
A('| Smell | CWE | Note |')
A('|---|---|---|')
A('| SSQ1 | CWE-798 Use of Hard-coded Credentials | |')
A('| SSQ2 | CWE-532 Insertion of Sensitive Information into Log File; CWE-312 Cleartext Storage of Sensitive Information | CWE-200 is discouraged for mapping and is not used |')
A('| SSQ3 | CWE-502 Deserialization of Untrusted Data | |')
A('| SSQ4 | CWE-74 Injection; CWE-94 Code Injection | |')
A('| SSQ5 | CWE-295 Improper Certificate Validation; CWE-319 Cleartext Transmission of Sensitive Information | |')
A('| SSQ6 | CWE-1395 Dependency on Vulnerable Third-Party Component | |')
os.makedirs(os.path.dirname(os.path.abspath(sys.argv[1])), exist_ok=True)
open(sys.argv[1], 'w').write('\n'.join(L) + '\n')
print('written', sys.argv[1], len(L), 'lines')
