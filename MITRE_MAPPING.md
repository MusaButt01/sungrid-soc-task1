# MITRE ATT&CK Mapping – SunGrid Solar SOC

Each detection in this repo is mapped to the MITRE ATT&CK technique it covers.
Reference: https://attack.mitre.org/

| # | Detection | Tactic | Technique ID | Technique Name | Why it maps |
|---|---|---|---|---|---|
| 1 | Brute Force Login Attempts | Credential Access | [T1110](https://attack.mitre.org/techniques/T1110/) | Brute Force | Repeated failed logins show an attacker guessing passwords |
| 2 | Suspicious PowerShell / Encoded Command | Execution | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | Command and Scripting Interpreter: PowerShell | Encoded or hidden PowerShell is a common way to run malicious code |
| 3 | New Privileged / Unauthorized Account | Persistence | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | Create Account: Local Account | Attackers create accounts to keep access after the first compromise |
| 3 | (same detection, related) | Persistence / Privilege Escalation | [T1098](https://attack.mitre.org/techniques/T1098/) | Account Manipulation | Adding a user to an admin group gives higher privileges |

## Detection → Playbook → Rule

| Detection | Playbook section | Sigma rule file |
|---|---|---|
| Brute Force Login Attempts | IR_PLAYBOOK.md → Detection 1 | rules/brute_force.yml |
| Suspicious PowerShell | IR_PLAYBOOK.md → Detection 2 | rules/powershell_encoded.yml |
| New Privileged Account | IR_PLAYBOOK.md → Detection 3 | rules/new_admin_account.yml |

> Note: rule file names above should match the actual Sigma files in this repository.

## Tactic coverage

| Tactic | Covered by |
|---|---|
| Credential Access | Detection 1 |
| Execution | Detection 2 |
| Persistence | Detection 3 |
