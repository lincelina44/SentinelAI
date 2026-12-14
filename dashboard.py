import json
from pathlib import Path
import pandas as pd
import streamlit as st
ROOT=Path(__file__).resolve().parent
st.set_page_config(page_title='SentinelAI',layout='wide')
st.title('SentinelAI — Security Log Analyzer')
st.caption('Synthetic security incidents | Read-only investigation | Actual saved experimental results')
runs=sorted((ROOT/'results').glob('*/metrics.json'))
if not runs: st.info('Run evaluate.py first.');st.stop()
path=st.selectbox('Experiment',runs,format_func=lambda x:x.parent.name)
m=json.loads(path.read_text());df=pd.read_csv(path.parent/'predictions.csv')
st.write(f"Processed {m['processed_cases']} / {m['planned_cases']} planned incidents | Model: {m['model'] or 'not run'}")
cols=st.columns(3);cols[0].metric('Rule accuracy',f"{m['rules']['accuracy']:.1%}")
a=m.get('agent',{});cols[1].metric('Agent accuracy',f"{a['accuracy']:.1%}" if a.get('accuracy') is not None else 'Not measured');cols[2].metric('Agent completed',str(a.get('completed',0)))
keys=['accuracy','precision','recall','f1','false_positive_rate']
if a.get('completed',0):
    chart=pd.DataFrame({'Rules (paired)':{k:m['paired_rules'][k] for k in keys},'Agent (paired)':{k:m['paired_agent'][k] for k in keys}})
else: chart=pd.DataFrame({'Rules only':{k:m['rules'][k] for k in keys}})
st.bar_chart(chart);st.dataframe(df,use_container_width=True)
traces=[json.loads(x) for x in (path.parent/'traces.jsonl').read_text().splitlines() if x.strip()]
if traces:
    chosen=st.selectbox('Investigation trace',traces,format_func=lambda x:x['id'])
    st.write(chosen['verdict'],chosen['explanation']);st.write(chosen['recommendation']);st.json(chosen['trace'])
