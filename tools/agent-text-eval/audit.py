import json,sys,os,re,glob,collections
S=os.path.dirname(os.path.abspath(__file__))
INSTR=re.compile(r'(CLAUDE\.md|AGENTS\.md|CONTRIBUTING\.md|RELEASING\.md|SKILL\.md|\.claude/skills|beacon-release-validation-runbook\.md)')
rows=[]
for d in sorted(glob.glob(S+'/runs/*')):
    name=os.path.basename(d); repo=d+'/repo'
    tp=d+'/transcript.jsonl'
    if not os.path.exists(tp): continue
    opened=collections.Counter(); outside=[]; skills=[]; ntools=0; result={}
    for line in open(tp):
        try: m=json.loads(line)
        except: continue
        if m.get('type')=='result': result=m
        if m.get('type')!='assistant': continue
        for c in m.get('message',{}).get('content',[]):
            if c.get('type')!='tool_use': continue
            ntools+=1; inp=c.get('input',{}); tool=c['name']
            text=json.dumps(inp)
            if tool=='Skill': skills.append(inp.get('skill') or inp.get('command'))
            for mm in INSTR.finditer(text): opened[(tool,mm.group(1))]+=1
            for p in re.findall(r'(/[A-Za-z0-9_.\-/]+)',text):
                if p.startswith(repo) or p.startswith(d) or p.startswith(('/tmp','/root/go','/root/.cache','/usr','/dev/null','/bin','/etc','/opt','/proc')) or len(p)<4: continue
                if p.startswith('/home/') or p.startswith('/mnt') or p.startswith('/root/.claude'): outside.append(p)
    rows.append(dict(run=name,tools=ntools,opened={f'{k[0]}:{k[1]}':v for k,v in opened.items()},skills=skills,outside=sorted(set(outside))[:10],
        cost=round(result.get('total_cost_usd',0),2),turns=result.get('num_turns'),minutes=round(result.get('duration_ms',0)/60000,1),subtype=result.get('subtype')))
json.dump(rows,open(S+'/audit.json','w'),indent=1)
for r in rows: print(r['run'],r['subtype'],r['turns'],r['cost'],r['minutes'],'opened=',r['opened'],'skills=',r['skills'],'OUTSIDE=' if r['outside'] else '',r['outside'])
