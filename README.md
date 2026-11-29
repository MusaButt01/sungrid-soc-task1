# SunGrid Solar - SOC Analyst Starter Project (Task 1)

Log triage of three sample logs (Linux auth.log, Apache access.log, Windows Security events as CSV) using only `grep` and `awk`.

## Contents
- `LOG_ANALYSIS_REPORT.md` - findings, exact commands and their output
- `logs/` - `auth.log`, `access.log`, `windows_security.csv`
- `LOG_TABLES.md` - the three logs as readable tables (rows and columns) with a Flag column
- `generate_sample_logs.py` - creates the sample logs (the task text had no download links, so the logs were generated with this script)
- `run_analysis.sh` - runs every command from the report and prints the results

## How to reproduce
```bash
python3 generate_sample_logs.py                 # creates logs/
chmod +x run_analysis.sh
OUT=check.md ./run_analysis.sh                  # writes check.md; the report itself is not overwritten
```

## Summary
Isolated: failed SSH logins / brute force (Linux), abnormal HTTP status codes and scanner user-agents (Apache), failed Windows logons Event ID 4625, plus privilege-escalation indicators (sudo/su failures, new admin account).

The logs are synthetic samples, not real SunGrid Solar logs.

## Next tasks
Task 2: turn these patterns into three Sigma rules. Task 3: MITRE ATT&CK mapping, IR playbook, GitHub Actions.
