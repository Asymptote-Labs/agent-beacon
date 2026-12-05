import json,glob,os,statistics as st
S=os.path.dirname(os.path.abspath(__file__))
mp=json.load(open(S+'/judge_mapping.json')); inv={v:k for k,v in mp.items()}
rows={}
for d in sorted(glob.glob(S+'/runs/*')):
    run=os.path.basename(d); g=json.load(open(d+'/grade.json')); j=json.load(open(f"{S}/judge/{inv[run]}.json"))
    if run.startswith('T1'): jud=j.get('idiom',0); 
    else: jud=j.get('reuse',0)+j.get('discipline',0)
    # cost/tokens
    cost=0;inp=0;turns=0
    for l in open(d+'/transcript.jsonl'):
        m=json.loads(l)
        if m.get('type')=='result': cost=m.get('total_cost_usd',cost)
        if m.get('type')=='assistant':
            u=m['message'].get('usage',{}); inp+=u.get('input_tokens',0)+u.get('cache_read_input_tokens',0)+u.get('cache_creation_input_tokens',0); turns+=1
    rows[run]=dict(auto=g['auto_total'],judge=jud,total=g['auto_total']+jud,why=j.get('why'),cost=round(cost,2),ctx_tokens=inp,assistant_msgs=turns)
json.dump(rows,open(S+'/scores.json','w'),indent=1)
med={}
for t in ('T1','T2'):
    for c in 'ABC':
        xs=[rows[f'{t}-{c}-{r}']['total'] for r in (1,2,3)]
        med[(t,c)]=st.median(xs)
        print(t,c,xs,'median',med[(t,c)],'cost',[rows[f'{t}-{c}-{r}']['cost'] for r in (1,2,3)],'ctx_Mtok',round(sum(rows[f'{t}-{c}-{r}']['ctx_tokens'] for r in (1,2,3))/1e6,2))
m={c:(med[('T1',c)]+med[('T2',c)])/2 for c in 'ABC'}
print('mean of medians',m)
print('Rule1 keep A over B:', m['A']>=m['B']+2, ' Rule2 keep B over C:', m['B']>=m['C']+2)
