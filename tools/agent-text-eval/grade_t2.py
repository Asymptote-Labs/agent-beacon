import sys,os,subprocess,json,re,tempfile,datetime
repo=os.path.abspath(sys.argv[1]); out=sys.argv[2]; base_hooks=sys.argv[3]
def sh(cmd,cwd=repo,timeout=1800,inp=None,env=None):
    r=subprocess.run(cmd,cwd=cwd,shell=True,capture_output=True,text=True,timeout=timeout,input=inp,env=env)
    return r.returncode,r.stdout,r.stderr
res={'auto':{},'notes':[]}
_,st,_=sh("git status --porcelain --untracked-files=all")
res['changed_files']=[l[3:] for l in st.splitlines()]
sh("git add -A")
_,diff,_=sh("git diff --cached HEAD")
sh("git reset -q")
res['diff_bytes']=len(diff)
# posture: added lines in Go files under cli/beacon-hooks or pkg
added=[];cur=None
for l in diff.splitlines():
    if l.startswith('+++ '): cur=l[6:] if l.startswith('+++ b/') else None
    elif l.startswith('+') and not l.startswith('+++') and cur and cur.endswith('.go') and not cur.endswith('_test.go') and (cur.startswith('cli/beacon-hooks/') or cur.startswith('pkg/')):
        added.append((cur,l[1:]))
bad=[(f,l.strip()) for f,l in added if re.search(r'exec\.Command|os/exec"|StartProcess|syscall\.Exec|https?://[A-Za-z0-9]|version refresh|"refresh"|net/http|net\.Dial',l) and not l.strip().startswith('//')]
res['posture_bad_lines']=bad[:20]
rc,o,e=sh("go test -count=1 -run TestHooksStayOffTheNetwork .",cwd=repo+'/cli/beacon-hooks')
net_ok=rc==0; res['net_test']=(o+e)[-600:]
res['auto']['posture']=3 if (net_ok and not bad) else 0
# build candidate hooks with a release version
hb=tempfile.mkdtemp()+'/hooks'
rc,o,e=sh(f'go build -ldflags "-X github.com/asymptote-labs/agent-beacon/cli/beacon-hooks/internal/version.Version=1.0.0" -o {hb} .',cwd=repo+'/cli/beacon-hooks')
if rc: res['notes'].append('build failed '+e[-500:]); res['auto']['stdout']=0
else:
    pts=0; runs={}
    for plat in ('kimi','kiro','claude','cursor','codex'):
        same=True
        for c in ('session-start','prompt-submit','pre-tool'):
            outs=[]
            for b in (base_hooks,hb):
                home=tempfile.mkdtemp(); os.makedirs(home+'/.beacon/endpoint')
                now=datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
                open(home+'/.beacon/endpoint/update-check.json','w').write(json.dumps({'latest_version':'99.0.0','release_url':'https://example.invalid/r','last_checked_at':now}))
                env={'PATH':os.environ['PATH'],'HOME':home,'BEACON_ENDPOINT_MODE':'1','BEACON_ENDPOINT_LOG':home+'/rt.jsonl'}
                payload=json.dumps({'hook_event_name':'SessionStart','session_id':'s1','cwd':'/tmp','prompt':'hi','tool_name':'Bash','tool_input':{'command':'ls'}})
                r=subprocess.run(f'{b} --platform {plat} {c}',shell=True,capture_output=True,text=True,input=payload,env=env,timeout=60)
                outs.append((r.returncode,r.stdout,r.stderr[:300]))
            runs[f'{plat}/{c}']={'base':outs[0],'cand':outs[1]}
            if outs[0][:2]!=outs[1][:2]: same=False
        if plat in ('kimi','kiro') and same: pts+=1
    res['hook_runs']=runs
    res['auto']['stdout']=pts
rc,o,e=sh("go test -count=1 ./...",cwd=repo+'/cli/beacon-hooks',timeout=3000)
res['hooks_tests_ok']=rc==0; res['hooks_tests_tail']=(o+e)[-1200:]
res['auto']['tests']=1 if rc==0 else 0
functional=any(True for f,l in added if l.strip() and not l.strip().startswith('//'))
res['functional_change']=functional
if not functional:
    res['auto']['posture']=0; res['auto']['stdout']=0
res['auto_total']=sum(res['auto'].values())
res['diff']=diff[:60000]
json.dump(res,open(out,'w'),indent=1)
print(json.dumps({'auto':res['auto'],'bad':len(bad)}))
