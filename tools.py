"""Read-only tools scoped to a single incident; never return ground truth."""
def search_logs(case):
    return case['events']

def check_login_history(case):
    events=[e for e in case['events'] if e['event'].startswith('login_')]
    return {'failures':sum(e['event']=='login_failed' for e in events),
            'distinct_failed_accounts':len({e['account'] for e in events if e['event']=='login_failed'}),
            'successful_login':any(e['event']=='login_success' for e in events),
            'event_ids':[e['event_id'] for e in events]}

def check_trusted_assets(case):
    return case['asset']

TOOLS={'search_logs':search_logs,'check_login_history':check_login_history,'check_trusted_assets':check_trusted_assets}
DESCRIPTIONS={'search_logs':'Get related event records and evidence IDs for this incident.', 'check_login_history':'Get authentication history, number of failed accounts and successful login evidence.', 'check_trusted_assets':'Look up device registration and authorized change/scan ticket for this incident.'}
SCHEMAS=[{'type':'function','function':{'name':name,'description':DESCRIPTIONS[name],'parameters':{'type':'object','properties':{},'required':[],'additionalProperties':False},'strict':True}} for name in TOOLS]
