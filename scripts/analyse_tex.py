# Second half of analyse.py (executed in its namespace): LaTeX macros and table bodies.
# The paper calls the smells SSQ1..SSQ6; the detector output and all keys below use the internal ids QS1..QS6.
# Kept in a separate file so that the computation above can be read without the output code.

# ---------------------------------------------------------------- corpus
c = corp
for k in LISTS:
    macro('RepoListed' + k, c[k]['listed']); macro('RepoOk' + k, c[k]['accessible']); macro('RepoQ' + k, c[k]['repos_q'])
    macro('RepoQNT' + k, c[k]['repos_q_nt']); macro('QFiles' + k, c[k]['qfiles']); macro('QFilesNb' + k, c[k]['q_nb'])
    macro('QFilesNT' + k, c[k]['q_nt']); macro('QFilesTest' + k, c[k]['q_test']); macro('HeadRecent' + k, c[k]['head_2026'])
    macro('HeadRecentPct' + k, pct(c[k]['head_2026'], c[k]['accessible'], 0))
macro('RepoOverlap', R['overlap_PE'])
macro('FilesCode', R['files_all']['code']); macro('ParseFailPct', pct(R['files_all']['parse'].get('fail', 0), len(files)))
macro('QFilesNbPct', pct(c['All']['q_nb'], c['All']['qfiles'], 0))
macro('TForksSpecific', R['T']['with_specific']); macro('TParents', R['T']['parents'])
fu = R['funnel']
macro('FunnelPAll', fu['P']['dataset_repositories']); macro('FunnelPNonFork', fu['P']['non_fork'])
macro('FunnelNIndex', fu['N']['index_projects']); macro('FunnelNCand', fu['N']['name_candidates']); macro('FunnelNFound', fu['N']['candidates_found'])
macro('FunnelNDep', fu['N']['with_qiskit_requirement']); macro('FunnelNLinked', fu['N']['with_github_link'])
macro('FunnelNRepos', fu['N']['distinct_repositories']); macro('FunnelNKnown', fu['N']['already_on_P_or_E'])
macro('FunnelNAfterP', fu['N']['new_first_upload_after_2024_10_15']); macro('FunnelNAfterSunset', fu['N']['new_first_upload_after_2025_07_01'])
macro('FunnelNAfterPPct', pct(fu['N']['new_first_upload_after_2024_10_15'], fu['N']['new'], 0))
macro('FindingsAll', R['reported']['all']); macro('FindingsDev', R['reported']['dev']); macro('FindingsN', R['reported']['N'])
macro('FindingsRejected', R['rejected']); macro('FindingsKept', len(findings))
macro('OrgRepos', R['org']['repos_nt']); macro('OrgSmellOcc', R['org']['nt_smell_occ']); macro('OrgSmellRepos', R['org']['nt_smell_repos'])
macro('SdkTest', R['org']['sdk_test']); macro('SdkNT', R['org']['sdk_nt']); macro('SdkNTSmell', R['org']['sdk_nt_smell'])

# ---------------------------------------------------------------- prevalence
NAMES = {'QS1': 'Sone', 'QS2': 'Stwo', 'QS3': 'Sthree', 'QS3qpy': 'SthreeQpy', 'QS3pickle': 'SthreePkl', 'QS3other': 'SthreeOth',
         'QS4': 'Sfour', 'QS5': 'Sfive', 'QS6': 'Ssix', 'Any': 'Sany', 'AnyQ': 'SanyQ', 'L': 'Lall', 'Lqpy': 'Lqpy', 'Lpickle': 'Lpkl',
         'Lother': 'Loth', 'F': 'Ffloat', 'AnyNoFloat': 'SanyNoFloat', 'AnyAll': 'SanyAll'}
for g, nm in NAMES.items():
    p = prev[g]
    macro(nm + 'Occ', p['all']['occ']); macro(nm + 'OccTest', p['test']['occ']); macro(nm + 'OccNT', p['nt']['occ'])
    macro(nm + 'FilesNT', p['nt']['files']); macro(nm + 'ReposNT', p['nt']['repos'])
    for k in LISTS:
        q = p['nt_' + k]
        macro(nm + 'Repos' + k, q['repos']); macro(nm + 'Pct' + k, f"{q['pct']:.1f}")
        macro(nm + 'Lo' + k, f"{q['lo']:.1f}"); macro(nm + 'Hi' + k, f"{q['hi']:.1f}"); macro(nm + 'OccNT' + k, q['occ'])
    macro(nm + 'ReposNoOrg', p['nt_noorg']['repos']); macro(nm + 'PctNoOrg', pct(p['nt_noorg']['repos'], p['nt_noorg']['den']))
macro('RepoQNTNoOrg', prev['Any']['nt_noorg']['den'])
CN = {'QS1': 'One', 'QS2': 'Two', 'QS3': 'Three', 'QS3qpy': 'ThreeQpy', 'QS3pickle': 'ThreePkl', 'QS4': 'Four', 'QS5': 'Five', 'QS6': 'Six', 'F': 'Float'}
for g, nm in CN.items():
    for k in ('Dev', 'N', 'All', 'P', 'E'):
        q = cond[g][k]
        macro('Cond' + nm + 'Base' + k, q['base']); macro('Cond' + nm + 'Hit' + k, q['hit']); macro('Cond' + nm + 'Pct' + k, f"{q['pct']:.1f}")
        macro('Cond' + nm + 'Out' + k, q['outside'])
macro('QpyTopRepo', conc['Lqpy']['top']); macro('QpySmellTopRepo', conc['QS3qpy']['top']); macro('SthreeTopRepo', conc['QS3']['top'])
macro('SoneTopRepo', conc['QS1']['top'])
macro('NbWithOutput', R['notebooks_with_output']['files'])

# ---------------------------------------------------------------- call sites
GN = {'dev': 'Dev', 'N': 'N', 'all': 'All'}
IN = {'ibmq': 'Ibmq', 'ibm_provider': 'Prov', 'runtime': 'Run', 'other_vendor': 'Oth', 'unresolved_receiver': 'Unk'}
for g, G in GN.items():
    a = auth[g]
    t = C(a['totals'])
    n = sum(t.values())
    macro('Auth' + G, n); macro('AuthStored' + G, t['stored']); macro('AuthStoredPct' + G, pct(t['stored'], n, 0))
    macro('AuthRuntime' + G, t['runtime_read']); macro('AuthUnres' + G, t['unresolved']); macro('AuthPlaceholder' + G, t['placeholder'])
    macro('AuthHard' + G, t['hardcoded']); macro('AuthFiles' + G, a['files']); macro('AuthRepos' + G, a['repos'])
    macro('AuthNonLit' + G, t['runtime_read'] + t['unresolved'])
    for i, I in IN.items():
        for suffix, tab in (('', a['sites']), ('Nb', a['sites_nb']), ('Py', a['sites_py'])):
            s = C(tab.get(i, {}))
            ni = sum(s.values())
            passing = ni - s['stored']
            macro('Site' + I + suffix + 'N' + G, ni); macro('Site' + I + suffix + 'Stored' + G, s['stored'])
            macro('Site' + I + suffix + 'StoredPct' + G, pct(s['stored'], ni, 0)); macro('Site' + I + suffix + 'Passing' + G, passing)
            macro('Site' + I + suffix + 'Hard' + G, s['hardcoded']); macro('Site' + I + suffix + 'HardPct' + G, pct(s['hardcoded'], passing, 0))
            macro('Site' + I + suffix + 'Env' + G, s['runtime_read']); macro('Site' + I + suffix + 'EnvPct' + G, pct(s['runtime_read'], passing, 0))
    cu = a['current']
    macro('Cur' + G + 'Sites', cu['sites']); macro('Cur' + G + 'Passing', cu['passing']); macro('Cur' + G + 'Hard', cu['hard'])
    macro('Cur' + G + 'Upper', f"{cu['upper']:.1f}"); macro('Cur' + G + 'UpperPassing', f"{cu['upper_passing']:.1f}"); macro('Cur' + G + 'Repos', cu['repos'])
    macro('Cur' + G + 'HardPct', pct(cu['hard'], cu['passing'], 0))
macro('AuthSitesAllCode', R['auth_all_code']['sites'])
macro('PlaceholderNb', R['placeholder_sites_nt'].get('nb', 0)); macro('PlaceholderDocs', R['placeholder_sites_nt'].get('docs', 0))
macro('PlaceholderSrc', R['placeholder_sites_nt'].get('src', 0))
macro('PlaceholderTest', sum(v for k, v in R['placeholder_sites'].items() if k.startswith('test')))
for g, G in (('dev', 'Dev'), ('N', 'N')):
    w = R['writers'][g]
    macro('Writer' + G, w['files']); macro('WriterHard' + G, w['hardcoded']); macro('WriterHardPct' + G, pct(w['hardcoded'], w['files'], 0))

# ---------------------------------------------------------------- credentials
for g, G in GN.items():
    q = R['QS1'][g]
    macro('Cred' + G + 'Occ', q['occ']); macro('Cred' + G + 'Files', q['files']); macro('Cred' + G + 'Repos', q['repos'])
    macro('Cred' + G + 'ReposNT', q['nt_repos']); macro('Cred' + G + 'Tokens', q['tokens'])
    macro('Cred' + G + 'TokLegacy', q['tokens_by_format'].get('ibm_legacy', 0)); macro('Cred' + G + 'TokCloud', q['tokens_by_format'].get('ibm_cloud', 0))
    macro('Cred' + G + 'TokOther', q['tokens_by_format'].get('other_secret', 0))
    macro('Cred' + G + 'Nb', q['by_kind'].get('ipynb', 0)); macro('Cred' + G + 'NbPct', pct(q['by_kind'].get('ipynb', 0), q['occ'], 0))
    macro('Cred' + G + 'Pos', q['by_form'].get('pos', 0)); macro('Cred' + G + 'Kw', q['by_form'].get('kw', 0))
    macro('Cred' + G + 'Lex', q['by_form'].get('lexical', 0)); macro('Cred' + G + 'Assign', q['by_form'].get('assign', 0))
    macro('Cred' + G + 'Legacy', q['by_subtype'].get('ibm_legacy', 0)); macro('Cred' + G + 'Cloud', q['by_subtype'].get('ibm_cloud', 0))
    macro('Cred' + G + 'ReposLegacy', q['repos_by_format'].get('ibm_legacy', 0)); macro('Cred' + G + 'ReposCloud', q['repos_by_format'].get('ibm_cloud', 0))
    if q['median_age_months'] is not None:
        macro('Cred' + G + 'MedianAge', f"{q['median_age_months']:.0f}"); macro('Cred' + G + 'Before', q['changed_before_sunset'])
        macro('Cred' + G + 'Dated', q['dated_files']); macro('Cred' + G + 'After', q['dated_files'] - q['changed_before_sunset'])
        macro('Cred' + G + 'ReposAfter', q['repos_with_files_after_sunset'])
        macro('Cred' + G + 'ChangedLatest', q['last_changed_years'].get(2026, q['last_changed_years'].get('2026', 0)))
sh = R['QS1']['shared']
macro('CredSharedTokens', sh['tokens']); macro('CredSharedRepos', sh['repos']); macro('CredSharedOcc', sh['occ']); macro('CredSharedMax', sh['max_repos'])
macro('CredBoth', R['QS1']['tokens_on_both'])
cu = R['QS1']['current']
macro('KeyOcc', cu['occ']); macro('KeyKeys', cu['keys']); macro('KeyRepos', cu['repos']); macro('KeyFiles', cu['files'])
macro('KeyTopRepo', cu['top_repo']); macro('KeyChangedLatest', cu['changed_2026']); macro('KeyNb', cu['by_kind'].get('ipynb', 0))
for g, G in (('dev', 'Dev'), ('N', 'N')):
    q = R['QS2'][g]
    macro('Out' + G + 'Occ', q['occ']); macro('Out' + G + 'Files', q['files']); macro('Out' + G + 'Repos', q['repos'])
    s = R['sweep'][g]
    macro('SweepHex' + G, s['hex']['lines']); macro('SweepHexSink' + G, s['hex']['sink']); macro('SweepHexLex' + G, s['hex']['lexical'])
    macro('SweepHexRej' + G, s['hex']['rejected']); macro('SweepHexMiss' + G, s['hex']['miss'])
    macro('SweepHexCov' + G, s['hex']['sink'] + s['hex']['lexical']); macro('SweepHexReal' + G, s['hex']['lines'] - s['hex']['rejected'])
    macro('SweepKey' + G, s['key']['lines']); macro('SweepKeySink' + G, s['key']['sink'] + s['key']['lexical'])
    macro('SweepKeyKw' + G, s['key']['miss_keyword']); macro('SweepKeyOther' + G, s['key']['miss_other']); macro('SweepKeyOtherNT' + G, s['key']['miss_other_nt'])
ac = R['account_files']
macro('AcctScanned', ac['repos_scanned']); macro('AcctFiles', ac['files']); macro('AcctRepos', ac['repos']); macro('AcctNonTemplate', ac['non_template'])
macro('AcctWithKey', ac['with_key']); macro('AcctKeyRepoHasSone', ac['with_key_repo_has_qs1']); macro('AcctSaved', ac['qiskit_json'] + ac['qiskitrc'])
macro('KeyReposWithEnv', cu['repos'] + ac['with_key_repos'] - ac['with_key_repo_has_qs1'])
macro('KeyKeysWithEnv', cu['keys'] + ac['with_key'])

# ---------------------------------------------------------------- loaders, OpenQASM, installs, manifests
for g, G in GN.items():
    lo = loaders[g]
    o = C(lo['origin'])
    macro('Load' + G, lo['calls']); macro('Load' + G + 'Repos', lo['repos']); macro('Load' + G + 'Caller', o['caller'] + o['remote'])
    macro('Load' + G + 'Literal', o['literal']); macro('Load' + G + 'Memory', o['memory']); macro('Load' + G + 'Unres', o['unresolved'])
    macro('Load' + G + 'CallerPct', pct(o['caller'] + o['remote'], lo['calls'], 0))
    for s, S_ in (('qpy', 'Qpy'), ('pickle', 'Pkl'), ('numpy', 'Npy'), ('torch', 'Torch'), ('yaml', 'Yaml')):
        b = lo['by_loader'][s]
        macro('Load' + G + S_, b['calls']); macro('Load' + G + S_ + 'Repos', b['repos']); macro('Load' + G + S_ + 'Smell', b['smell'])
        macro('Load' + G + S_ + 'SmellRepos', b['smell_repos'])
    macro('Load' + G + 'SmellSrc', lo['smell_by_role'].get('src', 0)); macro('Load' + G + 'SmellSrcRepos', lo['smell_src_repos'])
    macro('Load' + G + 'SmellNb', lo['smell_by_kind'].get('ipynb', 0))
lt = R['loaders_test']
macro('LoadTest', lt['calls']); macro('LoadTestMemory', lt['origin'].get('memory', 0)); macro('LoadTestMemoryPct', pct(lt['origin'].get('memory', 0), lt['calls'], 0))
q = R['QS4']
macro('QasmCalls', q['parse_calls']); macro('QasmCallsNT', q['parse_calls_nt']); macro('QasmReposNT', q['parse_repos_nt'])
macro('QasmFlaggedDev', q['flagged']['dev']); macro('QasmFlaggedN', q['flagged']['N']); macro('QasmFlagged', q['flagged']['dev'] + q['flagged']['N'])
macro('QasmFlaggedNTDev', q['flagged_nt']['dev']); macro('QasmFlaggedNTN', q['flagged_nt']['N']); macro('QasmTestSdk', q['test_sdk'])
macro('QasmLiteral', q['by_arg']['literal']); macro('QasmParam', q['by_arg']['param'])
macro('DecCalls', R['decoder']['calls']); macro('DecCallsNT', R['decoder']['calls_nt']); macro('DecReposNT', R['decoder']['repos_nt'])
for g, G in GN.items():
    i = inst[g]
    macro('Inst' + G, i['cmds']); macro('Inst' + G + 'Files', i['files']); macro('Inst' + G + 'Repos', i['repos'])
    macro('Inst' + G + 'Float', i['floating']); macro('Inst' + G + 'FloatPct', pct(i['floating'], i['cmds'], 0)); macro('Inst' + G + 'FloatRepos', i['floating_repos'])
    macro('Inst' + G + 'SdkPins', i['sdk_pins']); macro('Inst' + G + 'Clear', i['sdk_pins_clear']); macro('Inst' + G + 'Pins', i['pins'])
    macro('Inst' + G + 'PinRepos', i['pin_repos']); macro('Inst' + G + 'PinOld', i['pin_class'].get('old', 0)); macro('Inst' + G + 'PinRecent', i['pin_class'].get('recent', 0))
    macro('Inst' + G + 'PinOldRepos', i['pin_class_repos']['old']); macro('Inst' + G + 'PinRecentRepos', i['pin_class_repos']['recent'])
    macro('Inst' + G + 'PinQpy', i['pin_same_file_qpy'])
    d = deps[g]
    macro('Dep' + G + 'Repos', d['repos_q']); macro('Dep' + G + 'Decl', d['declaring']); macro('Dep' + G + 'Held', d['held_back'])
    macro('Dep' + G + 'HeldPct', pct(d['held_back'], d['declaring'], 0)); macro('Dep' + G + 'HeldOld', d['held_back_old'])
    macro('Dep' + G + 'HeldOldPct', pct(d['held_back_old'], d['declaring'], 0)); macro('Dep' + G + 'HeldRecent', d['held_back_recent'])
    macro('Dep' + G + 'Qpy', d['qpy_repos']); macro('Dep' + G + 'QpyDecl', d['qpy_declaring']); macro('Dep' + G + 'QpyHeld', d['qpy_held_back'])
    macro('Dep' + G + 'QpyHeldOld', d['qpy_held_back_old']); macro('Dep' + G + 'QpySmell', d['qpy_smell_repos'])
    macro('Dep' + G + 'QpySmellDecl', d['qpy_smell_declaring']); macro('Dep' + G + 'QpySmellHeld', d['qpy_smell_held_back'])
    macro('Dep' + G + 'QpySmellHeldOld', d['qpy_smell_held_back_old'])
macro('PinTutorial', inst['all']['pin_versions'].get('0.32.1', 0))
macro('NewestRelease', R['newest_release'])
te = R['teaching']
macro('EduListed', te['listed']); macro('EduN', te['with_programs'])
for key, K in (('edu', 'Edu'), ('rest', 'Rest')):
    for g, nm in (('QS1', 'One'), ('Any', 'Any'), ('F', 'Float'), ('QS6', 'Six'), ('QS3', 'Three')):
        macro(K + nm, te[key][g]['k']); macro(K + nm + 'Pct', f"{te[key][g]['pct']:.0f}")
macro('RestN', te['rest']['Any']['n'])
macro('ParListed', te['parents']['listed']); macro('ParN', te['parents']['with_programs'])
for g, nm in (('QS1', 'One'), ('Any', 'Any'), ('F', 'Float'), ('QS6', 'Six')):
    macro('Par' + nm, te['parents'][g]['k'])
cp = R['copies']
macro('CopyFamily', cp['family_repos']); macro('CopyCopies', cp['copies']); macro('CopyTokens', cp['family_tokens'])
macro('CopyOldPins', cp['old_pins']); macro('CopyOldPinsIn', cp['old_pins_in_family'])
macro('CopyReposDev', cp['lists'].get('dev', 0)); macro('CopyReposN', cp['lists'].get('N', 0))

# ---------------------------------------------------------------- baselines
if 'bandit' in R:
    b = R['bandit']
    macro('BanditFiles', b['files']); macro('BanditResults', b['results']); macro('BanditErrors', b['errors'])
    macro('BanditCredHits', R['baseline_noise']['bandit_cred_hits'])
    macro('BanditCredInTestsPct', pct(R['baseline_noise']['bandit_cred_in_tests'], R['baseline_noise']['bandit_cred_hits'], 0))
    for k, nm in (('B301', 'Bpickle'), ('B614', 'Btorch'), ('B307', 'Beval'), ('B102', 'Bexec'), ('B506', 'Byaml')):
        macro(nm + 'Hits', b['rules'].get(k, {}).get('hits', 0)); macro(nm + 'Files', b['rules'].get(k, {}).get('files', 0))
    for g_, nm_ in (('QS1', 'One'), ('QS2', 'Two'), ('QS3:qpy', 'Qpy'), ('QS3:pickle', 'Pkl'), ('QS3:torch', 'Torch'), ('QS3:yaml', 'Yaml'),
                    ('QS3:numpy', 'Npy'), ('QS4', 'Four'), ('QS5', 'Five'), ('QS6:pin', 'Pin'), ('QS6:float', 'Float')):
        r_ = bl.get(g_, dict(n=0, bandit=0, ds=0, nt=0, smell=0))
        macro('U' + nm_ + 'N', r_['n']); macro('U' + nm_ + 'Bandit', r_['bandit']); macro('U' + nm_ + 'Ds', r_['ds']); macro('U' + nm_ + 'NT', r_['nt'])
        macro('U' + nm_ + 'Smell', r_['smell'])
    fq = R['baseline_qs1_form']
    for k, nm in (('kw', 'Kw'), ('pos', 'Pos'), ('lexical', 'Lex'), ('assign', 'Assign')):
        macro('UOne' + nm, fq.get(k, {}).get('n', 0)); macro('UOne' + nm + 'Bandit', fq.get(k, {}).get('bandit', 0)); macro('UOne' + nm + 'Ds', fq.get(k, {}).get('ds', 0))
    ff = R['baseline_qs1_format']
    for k, nm in (('ibm_cloud', 'Cloud'), ('ibm_legacy', 'Legacy')):
        macro('UOne' + nm, ff.get(k, {}).get('n', 0)); macro('UOne' + nm + 'Bandit', ff.get(k, {}).get('bandit', 0))
        macro('UOne' + nm + 'Ds', ff.get(k, {}).get('ds', 0)); macro('UOne' + nm + 'DsIbm', ff.get(k, {}).get('ds_ibm', 0))
if 'detect_secrets' in R:
    macro('DsHits', R['detect_secrets']['hits']); macro('DsFiles', R['detect_secrets']['files'])
    o = R['ds_other']
    macro('DsOther', o['total']); macro('DsOtherDigest', o['groups'].get('digest or identifier', 0)); macro('DsOtherData', o['groups'].get('encoded data', 0))
    macro('DsOtherPlaceholder', o['groups'].get('keyword and placeholder', 0)); macro('DsOtherKeyword', o['groups'].get('keyword and high-entropy value', 0))
    macro('DsOtherKeywordNT', o['keyword_high_entropy_nt']); macro('DsOtherRest', o['groups'].get('other', 0) + o['groups'].get('stored output', 0))
    macro('DsOtherRejected', o['groups'].get('rejected finding', 0))
macro('LintqWarnings', 153); macro('LintqPrograms', 151); macro('LintqCorpus', 7568); macro('LintqWriters', 453); macro('LintqWritersHard', 145)
macro('LintqWritersPct', pct(145, 453, 0)); macro('LintqProgramPct', pct(151, 7568, 1))
macro('CredFilePctDev', pct(R['QS1']['dev']['files'], c['Dev']['qfiles'], 1)); macro('CredFilePctN', pct(R['QS1']['N']['files'], c['N']['qfiles'], 1))

# ---------------------------------------------------------------- inspection
if val:
    for g, G in (('dev', 'Dev'), ('heldout', 'Held')):
        v = val[g]
        for k, nm in (('QS1', 'One'), ('QS2', 'Two'), ('QS3', 'Three'), ('QS4', 'Four'), ('QS5', 'Five'), ('QS6', 'Six'), ('L', 'Load'), ('F', 'Float'),
                      ('Smells', 'Smell'), ('Total', 'Tot')):
            macro('V' + G + nm + 'N', v[k]['n']); macro('V' + G + nm + 'TP', v[k]['tp']); macro('V' + G + nm + 'FP', v[k]['fp'])
            macro('V' + G + nm + 'Unsure', v[k]['unsure'])
        macro('V' + G + 'LoadMissed', v['L']['uncontrolled']); macro('V' + G + 'OriginN', v['origin_n']); macro('V' + G + 'OriginAgree', v['origin_agree'])
        lo_, hi_ = wilson(v['Smells']['tp'], v['Smells']['n'])
        macro('V' + G + 'SmellPrec', pct(v['Smells']['tp'], v['Smells']['n'], 0)); macro('V' + G + 'SmellLo', f'{100 * lo_:.0f}')
    macro('VAllN', val['dev']['Total']['n'] + val['heldout']['Total']['n'])
    macro('VAllFP', val['dev']['Total']['fp'] + val['heldout']['Total']['fp'])
    macro('VAllUnsure', val['dev']['Total']['unsure'] + val['heldout']['Total']['unsure'])
    macro('ValAuthorN', val['author']['n']); macro('ValAuthorOverturned', val['author']['overturned'] + val['author']['origin_overturned'])
    n_over = val['author']['overturned'] + val['author']['origin_overturned']
    macro('ValAuthorChangedText', {0: 'none', 1: 'one'}.get(n_over, str(n_over)))
    macro('ValSecondN', val['second']['n']); macro('ValKappa', f"{val['second'].get('kappa', 0):.2f}")
    macro('ValSecondAgree', val['second'].get('agree', 0))
macro('BulletinsAll', R['bulletins']['n']); macro('BulletinsQpy', R['bulletins']['qpy'])


# ---------------------------------------------------------------- table bodies
def cell(x):
    return num(x) if not isinstance(x, str) else x


def trow(*cells):
    return ' & '.join(cell(x) for x in cells) + r' \\'


os.makedirs(PAPER, exist_ok=True)
with open(os.path.join(PAPER, 'tab_corpus.tex'), 'w') as fh:
    fh.write('% Generated by scripts/analyse.py\n')
    for key in ('P', 'E', 'T', 'N'):
        c_ = corp[key]
        fh.write(trow(key, c_['listed'], c_['accessible'], c_['repos_q'], c_['qfiles'], c_['q_nb'], c_['q_nt'],
                      pct(c_['head_2026'], c_['accessible'], 0)) + '\n')
        if key == 'T':
            fh.write('\\addlinespace[2pt]\n')
    c_ = corp['All']
    fh.write('\\midrule\n' + trow('All', c_['listed'], c_['accessible'], c_['repos_q'], c_['qfiles'], c_['q_nb'], c_['q_nt'],
                                  pct(c_['head_2026'], c_['accessible'], 0)) + '\n')
    fh.write('\\bottomrule\n')


def rp(g, k):
    q = prev[g]['nt_' + k]
    return f"{q['repos']} ({q['pct']:.1f})"


def condcell(g):
    if g not in cond:
        return '--'
    q = cond[g]['All']
    return f"{q['hit']}/{q['base']}"


def insp(key, group):
    v = val.get(group, {}).get(key) if val else None
    return f"{v['tp']}/{v['n']}" if v and v['n'] else '--'


PREV_ROWS = [
    ('QS1', r'\textbf{SSQ1} Hard-coded provider credential', 'QS1', 'QS1'),
    ('QS2', r'\textbf{SSQ2} Credential in notebook output', 'QS2', 'QS2'),
    ('QS3', r'\textbf{SSQ3} Deserialising data of uncontrolled origin', 'QS3', 'QS3'),
    ('QS3qpy', r'\quad with \texttt{qpy.load}', 'QS3qpy', None),
    ('QS3pickle', r'\quad with the pickle family', 'QS3pickle', None),
    ('QS4', r'\textbf{SSQ4} Dynamically assembled OpenQASM', 'QS4', 'QS4'),
    ('QS5', r'\textbf{SSQ5} Weakened transport security', 'QS5', 'QS5'),
    ('QS6', r'\textbf{SSQ6} SDK fixed to a release under advisory', 'QS6', 'QS6'),
]
with open(os.path.join(PAPER, 'tab_prev.tex'), 'w') as fh:
    fh.write('% Generated by scripts/analyse.py\n')

    def line(g, label, ck, vk):
        p_ = prev[g]
        return trow(label, p_['all']['occ'], p_['nt']['occ'], p_['nt']['repos'], rp(g, 'P'), rp(g, 'E'), rp(g, 'N'), condcell(ck) if ck else '--',
                    insp(vk, 'dev') if vk else '--', insp(vk, 'heldout') if vk else '--') + '\n'

    for g, label, ck, vk in PREV_ROWS:
        fh.write(line(g, label, ck, vk))
    fh.write('\\midrule\n')
    fh.write(line('Any', 'At least one smell', None, 'Smells'))
    fh.write(line('AnyQ', r'\quad quantum-specific variants only$^{a}$', None, None))
    fh.write('\\midrule\n')
    fh.write(r'\multicolumn{10}{@{}l}{\emph{Exposure indicators (not counted as smells)}} \\' + '\n')
    fh.write(line('L', r'Loader call, any origin of the data', None, 'L'))
    fh.write(line('Lqpy', r'\quad \texttt{qpy.load}', None, None))
    fh.write(line('F', r'Run-time install with an open version', 'F', 'F'))
    fh.write(line('AnyNoFloat', r'Smell or loader call', None, None))
    fh.write(line('AnyAll', r'Smell or any indicator$^{b}$', None, None))
    fh.write('\\bottomrule\n')
    fh.write(r'\multicolumn{10}{@{}l}{\footnotesize $^{a}$\,SSQ1, SSQ2, SSQ3 with \texttt{qpy.load}, SSQ4, SSQ5 and SSQ6.\quad '
             r'$^{b}$\,The broadest reading, in which every loader call and every open install counts.} \\' + '\n')

if 'bandit' in R:
    TOOL_ROWS = [('QS1', 'SSQ1 credential in program text', 'B105--B107', True), ('QS2', 'SSQ2 credential in cell output', None, True),
                 ('QS3:qpy', r'\texttt{qpy.load}', None, False), ('QS3:pickle', 'pickle family', 'B301', False),
                 ('QS3:torch', r'\texttt{torch.load}', 'B614', False), ('QS3:yaml', r'\texttt{yaml.load}', 'B506', False),
                 ('QS3:numpy', r'\texttt{numpy.load}, \texttt{allow\_pickle}', None, False), ('QS4', 'SSQ4 assembled OpenQASM', None, False),
                 ('QS6:pin', 'SSQ6 pin under advisory', None, False), ('QS6:float', 'install with an open version', None, False)]
    with open(os.path.join(PAPER, 'tab_tools.tex'), 'w') as fh:
        fh.write('% Generated by scripts/analyse.py\n')
        for g, label, rule, secret in TOOL_ROWS:
            r_ = bl.get(g, dict(n=0, bandit=0, ds=0, smell=0))
            bcell = (f"{r_['bandit']} ({rule})" if rule else ('no rule' if g.startswith('QS3') or g == 'QS4' else '--'))
            dcell = str(r_['ds']) if secret else '--'
            fh.write(trow(label, r_['n'], bcell, dcell) + '\n')
            if g == 'QS2':
                fh.write(r'\multicolumn{4}{@{}l}{\emph{Loader calls (SSQ3 and its indicator)}} \\' + '\n')
            if g == 'QS3:numpy':
                fh.write('\\addlinespace[2pt]\n')
        fh.write('\\bottomrule\n')

with open(os.path.join(PAPER, 'results.tex'), 'w') as fh:
    fh.write('% Generated by scripts/analyse.py. Do not edit by hand.\n')
    for k in sorted(M):
        fh.write(f'\\newcommand{{\\{k}}}{{{M[k]}}}\n')
json.dump(R, open(os.path.join(OUT, 'analysis.json'), 'w'), indent=1, sort_keys=True, default=str)
print('macros:', len(M))
