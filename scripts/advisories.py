"""Security bulletins for the Qiskit SDK, as published by IBM up to 30 November 2026.

Each entry: CVE id, publication date, component, effect, and the releases of the `qiskit` package it affects.
Ranges are half-open [low, high) in the numbering of the `qiskit` package on PyPI. Where a bulletin states an
inclusive upper bound that equals the release it names as the fix, we read the bound as exclusive.
`terra_from` is the first affected release of the former `qiskit-terra` package (its last release was 0.46.3,
so every later bound is irrelevant for it); None means that no qiskit-terra release is affected.

Sources: https://www.ibm.com/support/pages/node/<node>
"""
from packaging.version import Version, InvalidVersion

BULLETINS = [
    dict(cve='CVE-2025-1403', node=7183868, published='2025-02-21', component='qpy', effect='dos',
         ranges=[('0.45.0', '1.3.0')], terra_from='0.45.0'),
    dict(cve='CVE-2025-2000', node=7185949, published='2025-03-14', component='qpy', effect='code_execution',
         # bulletin: SDK 0.18.0 to 1.4.1; SDK 0.18.0 shipped in the qiskit package from 0.28.0
         ranges=[('0.28.0', '1.4.2')], terra_from='0.18.0'),
    dict(cve='CVE-2026-4870', node=7276123, published='2026-06-12', component='qasm2', effect='dos',
         # bulletin: 0.43.0 - 2.5.0, fixed in 1.4.6 and 2.4.2
         ranges=[('0.43.0', '1.4.6'), ('2.0.0', '2.4.2')], terra_from='0.24.0'),
    dict(cve='CVE-2026-19795', node=7285932, published='2026-09-03', component='qpy', effect='dos',
         ranges=[('2.1.0', '2.5.2')], terra_from=None),
    dict(cve='CVE-2026-116500', node=7295235, published='2026-11-05', component='qpy', effect='dos',
         ranges=[('2.4.0', '2.6.2')], terra_from=None),
    dict(cve='CVE-2026-116499', node=7295238, published='2026-11-05', component='qpy', effect='code_execution',
         # bulletin: v1.4.2 - v2.6.2, "addressed in Qiskit versions v2.6.2"
         ranges=[('1.4.2', '2.6.2')], terra_from=None),
    dict(cve='CVE-2026-116501', node=7295237, published='2026-11-05', component='c_api', effect='code_execution',
         ranges=[('2.4.0', '2.6.2')], terra_from=None),
]
LIST_DATE = '2026-11-30'


def _v(s):
    try:
        return Version(str(s))
    except InvalidVersion:
        return None


def applicable(package, version, components=('qpy', 'qasm2'), on_or_before=None):
    """Bulletins that affect `version` of `package` ('qiskit' or 'qiskit-terra').

    components: which parts of the SDK count (the C API cannot be reached from a Python program).
    on_or_before: ISO date; only bulletins published by then are returned.
    """
    v = _v(version)
    name = package.lower().replace('_', '-')
    out = []
    if v is None or name not in ('qiskit', 'qiskit-terra'):
        return out
    for b in BULLETINS:
        if b['component'] not in components:
            continue
        if on_or_before and b['published'] > on_or_before:
            continue
        if name == 'qiskit-terra':
            hit = b['terra_from'] is not None and v >= Version(b['terra_from'])
        else:
            hit = any(Version(lo) <= v < Version(hi) for lo, hi in b['ranges'])
        if hit:
            out.append(b)
    return out


def code_execution(package, version, on_or_before=None):
    """CVE ids of the code-execution bulletins for the QPY loader that affect this release."""
    return [b['cve'] for b in applicable(package, version, ('qpy',), on_or_before) if b['effect'] == 'code_execution']
