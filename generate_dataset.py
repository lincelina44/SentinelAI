"""Create synthetic incident summaries and supporting evidence; no real attacks."""
import random, json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
GROUPS = [('brute_force',20),('network_scan',20),('file_change',10),('normal_login',20),('failed_login',15),('admin_activity',15)]

def generate(seed=42):
    rng = random.Random(seed)
    cases=[]
    for i in range(max(n for _,n in GROUPS)):
        for kind,n in GROUPS:
            if i>=n: continue
            cid=f'INC-{len(cases)+1:03d}'
            category = {'brute_force':'auth','network_scan':'network','file_change':'file','normal_login':'auth','failed_login':'auth','admin_activity':rng.choice(['network','file'])}[kind]
            malicious=kind in ('brute_force','network_scan','file_change')
            source=f'192.0.2.{len(cases)+1}' # documentation-only addresses
            failures= rng.randint(3,16) if kind=='brute_force' else rng.randint(1,9) if kind=='failed_login' else 0
            ports= rng.randint(5,25) if kind=='network_scan' else rng.randint(8,25) if category=='network' else 0
            accounts= rng.randint(2,6) if kind=='brute_force' else 1
            approved=kind=='admin_activity'
            known=kind in ('normal_login','failed_login','admin_activity')
            changed=category=='file'
            events=[]
            if category=='auth':
                for j in range(failures):
                    events.append({'event':'login_failed','account':f'user{j%accounts+1}'})
                if kind=='normal_login' or (kind=='failed_login' and i%2==0) or (kind=='brute_force' and i%4==0):
                    events.append({'event':'login_success','account':'user1'})
            elif category=='network':
                events=[{'event':'connection','destination_port':p} for p in rng.sample(range(1000,9000),ports)]
            else:
                events=[{'event':'file_modified','path':'/lab/config/service.conf','integrity_changed':True}]
            for j,event in enumerate(events):
                event.update({'event_id':f'{cid}-E{j+1:02d}','source':source,'offset_seconds':j*3})
            cases.append({'id':cid,'alert':{'source':source,'type':category,'failed_logins':failures,'distinct_ports':ports,'file_changed':changed},'events':events,'asset':{'registered_device':known,'approved_change_or_scan':approved,'ticket':f'CHG-{i+100}' if approved else None},'truth':'malicious' if malicious else 'benign','scenario':kind})
    return cases

def main():
    path=ROOT/'data'/'incidents.json';path.parent.mkdir(exist_ok=True)
    cases=generate();path.write_text(json.dumps(cases,indent=2),encoding='utf-8')
    print(f'Generated {len(cases)} incidents at {path}')
if __name__=='__main__': main()
