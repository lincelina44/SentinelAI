"""Simple alert-threshold baseline (intentionally does not correlate context)."""
def classify(case):
    a=case['alert']
    if a['type']=='auth' and a['failed_logins']>=5:
        return 'malicious'
    if a['type']=='network' and a['distinct_ports']>=10:
        return 'malicious'
    if a['file_changed']:
        return 'malicious'
    return 'benign'
