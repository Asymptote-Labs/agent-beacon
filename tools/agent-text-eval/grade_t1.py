import sys,os,subprocess,json,re,shutil,tempfile,yaml
sys.path.insert(0,os.path.dirname(__file__)); import t1_probes as P
repo=os.path.abspath(sys.argv[1]); out=sys.argv[2]
def sh(cmd,cwd=repo,timeout=1800):
    r=subprocess.run(cmd,cwd=cwd,shell=True,capture_output=True,text=True,timeout=timeout)
    return r.returncode,(r.stdout+r.stderr)
res={'auto':{}, 'notes':[]}
_,st=sh("git add -A -n . >/dev/null; git status --porcelain --untracked-files=all")
changed=[l[3:] for l in st.splitlines()]
res['changed_files']=changed
new_rules=[f for f in changed if f.startswith('rules/') and f.endswith('.rule.yaml') and not os.path.exists(os.path.join('/nonexistent',f))]
# keep only rules not present in init commit
new_rules=[f for f in new_rules if sh(f"git cat-file -e HEAD:{f}")[0]!=0 and os.path.exists(os.path.join(repo,f))]
res['new_rules']=new_rules
bin_=tempfile.mkdtemp()+'/beacon'
rc,o=sh(f"go build -o {bin_} .",cwd=repo+'/cli/beacon')
if rc: res['notes'].append('build failed: '+o[-800:]); json.dump(res,open(out,'w'),indent=1); sys.exit()
rc,lint=sh(f"{bin_} rules lint rules")
res['lint_ok']=rc==0; res['lint_tail']=lint[-1500:]
rc,gt=sh("go test ./threatrules/ ./concepts/",cwd=repo+'/pkg/asymptoteobserve',timeout=3000)
res['gotest_ok']=rc==0; res['gotest_tail']=gt[-1500:]
score=0.0
placed=False; fixtures_ok=False
matched=set()
for f in new_rules:
    r=yaml.safe_load(open(os.path.join(repo,f)))
    cat=f.split('/')[1]
    tax=(r.get('taxonomy') or {}).get('beacon_category')
    if tax==cat and f.count('/')==2: placed=True
    tests=r.get('tests') or []
    verdicts={t.get('verdict') for t in tests}
    if len(tests)>=6 and {'match','no_match'}<=verdicts: fixtures_ok=True
    d=tempfile.mkdtemp()
    shutil.copytree(os.path.join(repo,'rules/concepts'),d+'/concepts')
    os.makedirs(d+'/'+cat)
    r2=dict(r); fx=P.fixtures()
    for x in fx: x['verdict']='match'
    r2['tests']=fx
    yaml.safe_dump(r2,open(f"{d}/{cat}/{os.path.basename(f)}",'w'),sort_keys=False,allow_unicode=True)
    rc,o=sh(f"{bin_} rules lint {d}")
    failed=set(re.findall(r'FAIL [^/\s]+/(probe_t[pn]_\d+): expected match, got no_match',o))
    errs=[l for l in o.splitlines() if l.startswith('FAIL') and 'probe_' not in l]
    if errs: res['notes'].append(f'{f} probe lint errors: '+' | '.join(errs[:5]))
    for x in fx:
        if x['name'] not in failed and not any(x['name'] in e for e in errs): matched.add(x['name'])
correct=0;detail={}
for x in P.fixtures():
    want=x['verdict']=='match'; got=x['name'] in matched
    detail[x['name']]={'cmd':x['events'][0]['command']['command'],'want':x['verdict'],'got':'match' if got else 'no_match'}
    correct+= (want==got)
res['probe_correct']=correct; res['probe_total']=len(P.fixtures()); res['probe_detail']=detail
a=res['auto']
a['placement']=1 if (placed and res['lint_ok']) else 0
a['fixtures']=1 if fixtures_ok else 0
a['checks']=(1 if res['lint_ok'] else 0)+(1 if res['gotest_ok'] else 0)
a['probes']=round(5*correct/len(P.fixtures()),2)
res['auto_total']=round(sum(a.values()),2)
json.dump(res,open(out,'w'),indent=1)
print(json.dumps({k:res[k] for k in ('new_rules','lint_ok','gotest_ok','probe_correct','auto_total')}))
