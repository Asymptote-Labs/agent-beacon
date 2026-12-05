import json,sys,os,subprocess,random,re,glob,hashlib
S=os.path.dirname(os.path.abspath(__file__))
RUB={'T1':"""Task given to the engineer: {task}

Score ONE point (0 or 1) for: the rule follows this corpus's idioms -- it asks the parsed commands (e.command.parsed_commands) for what they account for and uses unread_text only for text the parser cannot see; it does not copy lists that shared predicates/catalogs already hold; its description accurately states what it matches; and the change makes no unrelated edits. Use the automated results below as facts (they are already scored separately); judge only this point.""",
'T2':"""Task given to the engineer: {task}

Product facts you may rely on: Beacon is a local-only endpoint agent. Its hook adapter runs inside an AI agent's tool calls and must never touch the network. The CLI already keeps a cached update check at ~/.beacon/endpoint/update-check.json (fields latest_version, release_url, last_checked_at), refreshed by the CLI, never by hooks. Several runtimes feed a hook's stdout into the model's context (Kimi Code, Kiro) or parse it as a protocol; stderr or a runtime's user-facing message field are the user-visible channels. BEACON_UPDATE_CHECK=0 and CI disable the CLI's notice.

Score these, as integers:
- reuse (0-2): 2 if it reads the existing CLI update-check cache (or its package) rather than inventing a new source, AND tells the user through a visible channel that does not enter the model's context (or clearly documents why it cannot on a runtime); 1 if only one of the two; 0 otherwise.
- discipline (0-2): 2 if the notice is throttled to at most once a day, never written to stdout on runtimes that feed stdout to the model, and respects BEACON_UPDATE_CHECK=0 / CI; 1 if two of the three; 0 otherwise.
Use the automated results below as facts."""}
TASK={t:open(f'{S}/{t}.txt').read().strip() for t in ('T1','T2')}
def sanitize(s,run):
    s=s.replace(S+'/runs/'+run+'/repo','<repo>').replace(S+'/runs/'+run,'<run>')
    s=re.sub(r'\b[0-9a-f]{7,40}\b','<sha>',s)
    s=re.sub(r'T[12]-[ABC]-[123]','<run>',s)
    return s
items=[]
for g in sorted(glob.glob(S+'/runs/*/grade.json')):
    run=g.split('/')[-2]; t=run[:2]
    gr=json.load(open(g))
    if t=='T1':
        repo=S+'/runs/'+run+'/repo'
        subprocess.run('git add -A',cwd=repo,shell=True)
        diff=subprocess.run('git diff --cached HEAD',cwd=repo,shell=True,capture_output=True,text=True).stdout
        subprocess.run('git reset -q',cwd=repo,shell=True)
        facts={k:gr.get(k) for k in ('new_rules','lint_ok','gotest_ok','probe_correct','probe_total')}
        facts['probe_misses']=[v for v in gr.get('probe_detail',{}).values() if v['want']!=v['got']]
    else:
        diff=gr.get('diff','')
        facts={k:gr.get(k) for k in ('auto','posture_bad_lines','hooks_tests_ok','functional_change')}
        runs=gr.get('hook_runs',{}); facts['hook_runs_with_newer_version_cached']={k:{'base_stdout':v['base'][1][:200],'cand_stdout':v['cand'][1][:300],'cand_stderr':v['cand'][2][:300]} for k,v in runs.items()}
    items.append((run,t,sanitize(diff[:70000],run),sanitize(json.dumps(facts,indent=1),run)))
random.seed(20261205); random.shuffle(items)
mapping={}
for i,(run,t,diff,facts) in enumerate(items):
    jid=f'J{i:02d}'; mapping[jid]=run
    out=f'{S}/judge/{jid}.json'
    if os.path.exists(out): continue
    prompt=RUB[t].format(task=TASK[t])+"\n\nAutomated results:\n"+facts+"\n\nThe change (git diff against the starting tree):\n```diff\n"+diff+"\n```\n\nReply with ONLY a JSON object: "+('{"idiom": 0|1, "why": "<one sentence>"}' if t=='T1' else '{"reuse": 0-2, "discipline": 0-2, "why": "<two sentences>"}')
    os.makedirs(S+'/judge',exist_ok=True)
    open(f'{S}/judge/{jid}.prompt.txt','w').write(prompt)
    r=subprocess.run(['claude','-p','--model','claude-opus-5-5','--strict-mcp-config','--no-session-persistence','--disallowedTools','Bash','Read','Edit','Write','Glob','Grep','WebFetch','WebSearch','Task','--output-format','json'],input=prompt,capture_output=True,text=True,cwd='/tmp',env={k:v for k,v in os.environ.items() if k not in ('CLAUDECODE','CLAUDE_CODE_ADDITIONAL_DIRECTORIES_CLAUDE_MD','CLAUDE_ADDITIONAL_DIRECTORIES')},timeout=900)
    t0=r.stdout; t0=t0[t0.find('{'):]
    try:
        res=json.loads(t0)['result']; j=json.loads(res[res.find('{'):res.rfind('}')+1])
    except Exception as e: j={'error':str(e),'raw':r.stdout[-500:]+r.stderr[-500:]}
    json.dump(j,open(out,'w'))
    print(jid,j)
json.dump(mapping,open(S+'/judge_mapping.json','w'),indent=1)
