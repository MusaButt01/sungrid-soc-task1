# Incident Response Playbook – SunGrid Solar SOC

**Author:** Musa Butt (SOC Analyst Intern)
**Version:** 1.0
**Scope:** What an analyst should do when each of the three detections in this repo fires.

## General workflow (applies to every alert)

1. **Detect** – Alert fires from a Sigma rule / log search.
2. **Triage** – Confirm: true positive or false positive? Note time, host, user, source IP.
3. **Contain** – Stop the spread (block IP, disable account, isolate host).
4. **Eradicate** – Remove the cause (malware, rogue account, bad config).
5. **Recover** – Return systems to normal and monitor.
6. **Report** – Write down what happened and lessons learned.

Severity levels: **Low** (single event, no impact) · **Medium** (suspicious, unconfirmed) · **High** (confirmed compromise) · **Critical** (spreading / data loss).

---

## Detection 1 – Brute Force Login Attempts

| Item | Detail |
|---|---|
| **What fires it** | Many failed logins (e.g. 5+ in 5 minutes) from the same source IP or against the same account |
| **MITRE** | T1110 – Brute Force (see MITRE_MAPPING.md) |
| **Default severity** | Medium (High if a success follows the failures) |

**Triage**
- Check source IP: internal or external? Known to us?
- Which accounts were targeted? Any success after the failures?
- Check if the same IP hit other systems.

**Containment**
- Block the source IP at firewall / VPN.
- If an account was successfully accessed: disable it and kill active sessions.

**Eradication**
- Reset password of targeted accounts; enforce strong passwords and MFA.
- Check for any changes made by the attacker after login.

**Recovery**
- Re-enable accounts after password reset.
- Monitor the accounts and IP range for 7 days.

**Evidence to keep:** raw log lines, source IP, timestamps, targeted usernames.

---

## Detection 2 – Suspicious PowerShell / Encoded Command

| Item | Detail |
|---|---|
| **What fires it** | PowerShell launched with `-enc`, `-EncodedCommand`, `-nop`, `-w hidden` or download-and-run patterns |
| **MITRE** | T1059.001 – Command and Scripting Interpreter: PowerShell |
| **Default severity** | High |

**Triage**
- Decode the Base64 command and read what it does.
- Which user and host ran it? Was it a parent process like Word, a browser or a script?
- Is it a known admin script? If yes, mark as false positive and document.

**Containment**
- Isolate the host from the network.
- Disable the user account if compromise is likely.

**Eradication**
- Remove the malicious script / persistence (scheduled tasks, startup items, registry run keys).
- Run a full antivirus / EDR scan.

**Recovery**
- Restore the host from a clean state if needed.
- Reconnect and monitor closely for 14 days.

**Evidence to keep:** full command line, decoded payload, parent process, user, host, timestamp.

---

## Detection 3 – New Privileged / Unauthorized Account Created

| Item | Detail |
|---|---|
| **What fires it** | A new user account is created, or a user is added to an admin group, outside change control |
| **MITRE** | T1136.001 – Create Account: Local Account (and T1098 – Account Manipulation) |
| **Default severity** | High |

**Triage**
- Who created the account and from which host? Was there an approved change ticket?
- When was the account used for the first time?
- Check what the new account did after creation.

**Containment**
- Disable the new account immediately.
- Disable or reset the account that created it if it looks compromised.

**Eradication**
- Delete the rogue account after evidence is saved.
- Review all admin group members and remove anything unexpected.
- Look for other persistence methods.

**Recovery**
- Confirm the admin list matches the approved list.
- Add alerting for any future admin group change.

**Evidence to keep:** account name, creator, timestamp, group changes, activity of the new account.

---

## Escalation

| Condition | Escalate to |
|---|---|
| Any High / Critical confirmed incident | SOC supervisor immediately |
| Data theft or customer data involved | Management + legal / compliance |
| Cannot decide true vs false positive in 30 min | SOC supervisor |

## After-action checklist

- [ ] Incident notes written (what, when, who, how)
- [ ] Root cause identified
- [ ] Detection rule tuned if it was noisy
- [ ] Playbook updated with lessons learned
