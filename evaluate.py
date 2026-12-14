"""Run paired experiments and save real results, including failures."""
import argparse, csv, json, time, os
from pathlib import Path
from rule_based import classify
from ai_agent import make_client, investigate

ROOT=Path(__file__).resolve().parent

def metrics(rows, field):
    completed=[r for r in rows if r[field] in ('malicious','benign')]
    tp=sum(r['truth']=='malicious' and r[field]=='malicious' for r in completed)
    tn=sum(r['truth']=='benign' and r[field]=='benign' for r in completed)
    fp=sum(r['truth']=='benign' and r[field]=='malicious' for r in completed)
    fn=sum(r['truth']=='malicious' and r[field]=='benign' for r in completed)
    def div(a,b): return a/b if b else None
    return {'attempted':len(rows),'completed':len(completed),'tp':tp,'tn':tn,'fp':fp,'fn':fn,'accuracy':div(tp+tn,len(completed)),'precision':div(tp,tp+fp),'recall':div(tp,tp+fn),'f1':div(2*tp,2*tp+fp+fn),'false_positive_rate':div(fp,fp+tn),'mean_seconds':div(sum(r[field+'_seconds'] for r in completed),len(completed)),'coverage':div(len(completed),len(rows))}

def main():
    p=argparse.ArgumentParser();p.add_argument('--limit',type=int,default=100);p.add_argument('--baseline-only',action='store_true');p.add_argument('--tag',default='run');args=p.parse_args()
    if not 1<=args.limit<=100 or not args.tag.isalnum() and not args.tag.replace('-','').replace('_','').isalnum(): p.error('Use 1–100 cases and a simple tag.')
    cases=json.loads((ROOT/'data'/'incidents.json').read_text(encoding='utf-8'))[:args.limit]
    client=None if args.baseline_only else make_client()
    output=ROOT/'results'/args.tag;output.mkdir(parents=True,exist_ok=True)
    rows=[]; traces=[]
    fields=['id','scenario','truth','rules','rules_seconds','agent','agent_seconds','tool_count','error']
    with (output/'predictions.csv').open('w',newline='',encoding='utf-8') as f, (output/'traces.jsonl').open('w',encoding='utf-8') as tracefile:
        writer=csv.DictWriter(f,fieldnames=fields);writer.writeheader()
        for case in cases:
            start=time.perf_counter();rules=classify(case);elapsed=time.perf_counter()-start
            row={'id':case['id'],'scenario':case['scenario'],'truth':case['truth'],'rules':rules,'rules_seconds':elapsed,'agent':'not_run','agent_seconds':0,'tool_count':0,'error':''}
            fatal=False
            if client:
                start=time.perf_counter()
                try:
                    answer=investigate(case,client);row.update(agent=answer['verdict'],tool_count=len(answer['trace']))
                    tracefile.write(json.dumps({'id':case['id'],**answer})+'\n');tracefile.flush()
                except Exception as e:
                    print("Full API error:", str(e))
                    row['agent']='error';row['error']=type(e).__name__;fatal=getattr(e,'status_code',None) in (401,403,404,429)
                row['agent_seconds']=time.perf_counter()-start
            rows.append(row);writer.writerow(row);f.flush();print(f"{row['id']} truth={row['truth']} rules={rules} agent={row['agent']} tools={row['tool_count']} {row['error']}",flush=True)
            if fatal:
                print('Stopping on API access/rate error. Fix API access and rerun with a new tag.');break
    summary={'planned_cases':len(cases),'processed_cases':len(rows),'model':os.getenv('OPENAI_MODEL','gpt-5.6-terra') if client else None,'rules':metrics(rows,'rules')}
    if client:
        summary['agent']=metrics(rows,'agent')
        paired=[r for r in rows if r['agent'] in ('malicious','benign')]
        summary['paired_rules']=metrics(paired,'rules');summary['paired_agent']=metrics(paired,'agent')
    (output/'metrics.json').write_text(json.dumps(summary,indent=2),encoding='utf-8');print(json.dumps(summary,indent=2));print('Saved to',output)
if __name__=='__main__':main()
