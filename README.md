# SentinelAI
A starter implementation for an original course project on agentic AI and cybersecurity. All data is synthetic; no attacks are performed. Review and adapt the code, document AI assistance as required by your course, and report only results you actually obtain.

## Windows PowerShell
```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
Copy-Item .env.example .env
notepad .env
.\.venv\Scripts\python.exe generate_dataset.py
.\.venv\Scripts\python.exe evaluate.py --baseline-only --tag baseline
.\.venv\Scripts\python.exe evaluate.py --limit 6 --tag smoke
.\.venv\Scripts\python.exe evaluate.py --limit 100 --tag final
.\.venv\Scripts\python.exe -m streamlit run dashboard.py
```
API billing and model access are separate from ChatGPT. For a shorter experiment use `--limit 30` with a different tag. Do not reuse the same tag if preserving results. The first 6 and 30 include equal numbers from each of six scenarios; the full 100 is balanced malicious/benign. The baseline uses only the initial alert; the agent can look up additional contextual evidence. This evaluates two workflows, not the isolated effect of AI. A context-aware deterministic baseline is a useful extension. If the API fails, do not substitute invented results. `metrics.json` reports attempted/completed cases and matched-case metrics; report coverage and missing predictions. Mean latency excludes failed cases. The dataset is generated with a fixed seed, is simplistic and is not representative of a production SOC. The code performs no response actions. Never commit `.env` or real security logs.
