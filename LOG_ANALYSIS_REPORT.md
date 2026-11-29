# LOG ANALYSIS REPORT
## SunGrid Solar SOC Analyst Starter Project - Task 1

**Intern:** Musa Butt
**Client:** SunGrid Solar
**Task:** Identify suspicious events in the provided sample logs

---

## 1. Executive summary

I analysed three sample logs (Linux `auth.log`, Apache `access.log`, Windows Security log exported to CSV) using `grep` and `awk` only. Results:

- Linux SSH: **90** failed-authentication lines
- Apache: **32** requests with abnormal status codes (400/401/403/404/405/5xx), **18** lines with known scanner tool names
- Windows: **30** failed logons (Event ID 4625), **4** privilege/account-change events
- Linux privilege-related lines (sudo/su): **10**

> **My observation:** On 27 Nov 2026 the logs show three attack patterns: SSH password guessing from `203.0.113.50`, web scanning and admin-login guessing against Apache (`198.51.100.7`, `203.0.113.50`, `198.51.100.23`), and an RDP password-guessing run against Windows from `203.0.113.77`. Two of them end in a successful login (SSH account `backup`, Windows `administrator`) followed by privilege-escalation activity, so these are the highest-priority items.

## 2. Files reviewed

| File | Lines | SHA-256 (first 12) |
|---|---:|---|
| `logs/auth.log` | 128 | `432409d388f8` |
| `logs/access.log` | 142 | `e3afe4d2e38c` |
| `logs/windows_security.csv` | 54 | `9955345311e2` |

**Data source:** The task description did not contain download links, and the supervisor advised creating sample logs in a lab. These three files were therefore generated with `generate_sample_logs.py` (included in this repository, fixed random seed, so the results are reproducible). They are **synthetic sample logs**, not real SunGrid Solar logs, and use documentation-range IP addresses (`203.0.113.0/24`, `198.51.100.0/24`) and internal ranges.

A readable rows-and-columns view of the three logs is in `LOG_TABLES.md`.

First and last line of each file:

```text
# logs/auth.log
Nov 27 08:12:00 sungrid-srv sshd[1209]: Accepted publickey for itadmin from 10.0.0.15 port 56466 ssh2
Nov 27 16:31:53 sungrid-srv sshd[1872]: Failed password for root from 198.51.100.23 port 50642 ssh2
# logs/access.log
198.51.100.7 - - [27/Nov/2026:01:13:10 +0000] "GET /admin HTTP/1.1" 403 256 "-" "sqlmap/1.7.11#stable (https://sqlmap.org)"
198.51.100.23 - - [27/Nov/2026:15:20:24 +0000] "POST /admin/login HTTP/1.1" 401 180 "-" "python-requests/2.31.0"
# logs/windows_security.csv
TimeCreated,EventID,Account,SourceIP,LogonType,Detail
2026-11-27 14:26:17,4672,support_tmp,-,2,special_privileges_assigned
```

## 3. Environment and method

- Environment: Ubuntu 24.04.5 LTS, tools: grep, awk, sort, uniq
- Generated: 2026-11-29 08:42 UTC
- Method: inspect normal line format -> filter abnormal lines -> count by source IP/account -> interpret.
- All outputs below were produced by running `run_analysis.sh` on the three log files.

## 4. Finding 1 - Failed SSH logins (Linux auth.log)

**Why it matters:** Many `Failed password` / `Invalid user` lines from one source can mean password guessing (MITRE T1110 Brute Force).

**Command:**

```bash
grep -nE 'Failed password|authentication failure|Invalid user' logs/auth.log
```

**Output** (first 15 lines shown; 90 lines in total):

```text
34:Nov 27 14:02:02 sungrid-srv sshd[1411]: Failed password for root from 203.0.113.50 port 56350 ssh2
35:Nov 27 14:02:05 sungrid-srv sshd[1418]: Invalid user guest from 203.0.113.50 port 62892
36:Nov 27 14:02:05 sungrid-srv sshd[1425]: Failed password for invalid user guest from 203.0.113.50 port 62892 ssh2
37:Nov 27 14:02:06 sungrid-srv sshd[1426]: Invalid user pi from 203.0.113.50 port 49292
38:Nov 27 14:02:06 sungrid-srv sshd[1427]: Failed password for invalid user pi from 203.0.113.50 port 49292 ssh2
39:Nov 27 14:02:07 sungrid-srv sshd[1436]: Failed password for root from 203.0.113.50 port 60030 ssh2
40:Nov 27 14:02:09 sungrid-srv sshd[1441]: Invalid user ubuntu from 203.0.113.50 port 53588
41:Nov 27 14:02:09 sungrid-srv sshd[1449]: Failed password for invalid user ubuntu from 203.0.113.50 port 53588 ssh2
42:Nov 27 14:02:11 sungrid-srv sshd[1456]: Invalid user guest from 203.0.113.50 port 63506
43:Nov 27 14:02:11 sungrid-srv sshd[1465]: Failed password for invalid user guest from 203.0.113.50 port 63506 ssh2
44:Nov 27 14:02:14 sungrid-srv sshd[1470]: Failed password for root from 203.0.113.50 port 32203 ssh2
45:Nov 27 14:02:16 sungrid-srv sshd[1478]: Invalid user test from 203.0.113.50 port 59992
46:Nov 27 14:02:16 sungrid-srv sshd[1487]: Failed password for invalid user test from 203.0.113.50 port 59992 ssh2
47:Nov 27 14:02:18 sungrid-srv sshd[1494]: Invalid user oracle from 203.0.113.50 port 59682
48:Nov 27 14:02:18 sungrid-srv sshd[1502]: Failed password for invalid user oracle from 203.0.113.50 port 59682 ssh2
```

**Failed SSH attempts by source IP**

```bash
grep -E 'Failed password|Invalid user' logs/auth.log | grep -oE 'from [0-9a-fA-F.:]+' | awk '{print $2}' | sort | uniq -c | sort -rn | head -10
```

| Source IP | Failed attempts |
|---|---:|
| `203.0.113.50` | 79 |
| `198.51.100.23` | 9 |

Most active source IP: `203.0.113.50` (79 events).

**Command:**

```bash
grep -nE 'Accepted (password|publickey)' logs/auth.log
```

**Output** (first 15 lines shown; 15 lines in total):

```text
1:Nov 27 08:12:00 sungrid-srv sshd[1209]: Accepted publickey for itadmin from 10.0.0.15 port 56466 ssh2
4:Nov 27 08:52:00 sungrid-srv sshd[1224]: Accepted publickey for itadmin from 10.0.0.15 port 58761 ssh2
6:Nov 27 09:25:00 sungrid-srv sshd[1234]: Accepted publickey for itadmin from 10.0.0.12 port 40083 ssh2
8:Nov 27 09:48:00 sungrid-srv sshd[1237]: Accepted publickey for itadmin from 10.0.0.12 port 54734 ssh2
11:Nov 27 10:06:00 sungrid-srv sshd[1257]: Accepted publickey for itadmin from 10.0.0.15 port 48241 ssh2
13:Nov 27 10:35:00 sungrid-srv sshd[1265]: Accepted publickey for itadmin from 10.0.0.12 port 51154 ssh2
15:Nov 27 11:14:00 sungrid-srv sshd[1282]: Accepted publickey for itadmin from 10.0.0.15 port 49424 ssh2
18:Nov 27 11:20:00 sungrid-srv sshd[1298]: Accepted publickey for itadmin from 10.0.0.15 port 51912 ssh2
20:Nov 27 11:30:00 sungrid-srv sshd[1314]: Accepted publickey for itadmin from 10.0.0.15 port 59192 ssh2
22:Nov 27 11:42:00 sungrid-srv sshd[1330]: Accepted publickey for itadmin from 10.0.0.15 port 56592 ssh2
25:Nov 27 12:03:00 sungrid-srv sshd[1354]: Accepted publickey for itadmin from 10.0.0.15 port 58481 ssh2
27:Nov 27 12:41:00 sungrid-srv sshd[1367]: Accepted publickey for itadmin from 10.0.0.12 port 58858 ssh2
29:Nov 27 12:49:00 sungrid-srv sshd[1378]: Accepted publickey for itadmin from 10.0.0.12 port 54070 ssh2
32:Nov 27 13:08:00 sungrid-srv sshd[1397]: Accepted publickey for itadmin from 10.0.0.12 port 54968 ssh2
113:Nov 27 14:06:21 sungrid-srv sshd[1905]: Accepted password for backup from 203.0.113.50 port 51876 ssh2
```

_Note: 14 of the accepted logins are `itadmin` public-key logins from internal addresses. The last one (line 113) is `backup` by password from `203.0.113.50`, the same IP that failed 79 times above._

> **My observation:** 90 lines match; 79 of them come from `203.0.113.50` between 14:02:02 and 14:06:18 (about 4 minutes), trying `root` and common usernames (admin, test, oracle, ubuntu, pi, postgres, guest). This is a typical brute-force / dictionary pattern. A further 9 failures against `root` come from `198.51.100.23`. The important point is line 113: `Accepted password for backup` from `203.0.113.50` three seconds after the last failure, which suggests the attacker guessed the `backup` password. The other 14 accepted logins are `itadmin` public-key logins from internal `10.0.0.x` addresses and look normal. Next steps: block the IP, disable password login for SSH, reset the `backup` password and review what that account did (see Finding 4).

## 5. Finding 2 - Abnormal HTTP status codes and scanners (Apache access.log)

**Why it matters:** Bursts of 4xx/5xx responses from one IP, scanner user-agents and requests for sensitive paths indicate reconnaissance (MITRE T1595 Active Scanning). Errors alone do not prove a successful attack.

**Command:**

```bash
awk '$9 ~ /^(400|401|403|404|405|500|502|503)$/ {print}' logs/access.log
```

**Output** (first 15 lines shown; 32 lines in total):

```text
198.51.100.7 - - [27/Nov/2026:01:13:10 +0000] "GET /admin HTTP/1.1" 403 256 "-" "sqlmap/1.7.11#stable (https://sqlmap.org)"
198.51.100.7 - - [27/Nov/2026:01:13:11 +0000] "GET /admin/login HTTP/1.1" 403 256 "-" "sqlmap/1.7.11#stable (https://sqlmap.org)"
198.51.100.7 - - [27/Nov/2026:01:13:12 +0000] "POST /login?user=admin'-- HTTP/1.1" 400 256 "-" "sqlmap/1.7.11#stable (https://sqlmap.org)"
198.51.100.7 - - [27/Nov/2026:01:13:13 +0000] "GET /login?id=1%20OR%201=1 HTTP/1.1" 400 256 "-" "sqlmap/1.7.11#stable (https://sqlmap.org)"
198.51.100.7 - - [27/Nov/2026:01:13:14 +0000] "GET /.env HTTP/1.1" 404 256 "-" "sqlmap/1.7.11#stable (https://sqlmap.org)"
198.51.100.7 - - [27/Nov/2026:01:13:15 +0000] "GET /.git/config HTTP/1.1" 404 256 "-" "sqlmap/1.7.11#stable (https://sqlmap.org)"
198.51.100.7 - - [27/Nov/2026:01:13:16 +0000] "GET /api/report?id=1' HTTP/1.1" 500 256 "-" "sqlmap/1.7.11#stable (https://sqlmap.org)"
198.51.100.7 - - [27/Nov/2026:01:13:17 +0000] "GET /api/report?id=1%20UNION%20SELECT%201,2 HTTP/1.1" 500 256 "-" "sqlmap/1.7.11#stable (https://sqlmap.org)"
192.168.1.22 - - [27/Nov/2026:09:15:04 +0000] "GET /old-page.html HTTP/1.1" 404 128 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0"
192.168.1.31 - - [27/Nov/2026:11:40:51 +0000] "GET /api/report?id=7 HTTP/1.1" 500 310 "-" "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0"
203.0.113.50 - - [27/Nov/2026:13:50:01 +0000] "GET /shell.php HTTP/1.1" 404 200 "-" "Mozilla/5.00 (Nikto/2.1.6) (Evasions:None) (Test:Port Check)"
203.0.113.50 - - [27/Nov/2026:13:50:02 +0000] "GET /phpmyadmin/ HTTP/1.1" 404 200 "-" "Mozilla/5.00 (Nikto/2.1.6) (Evasions:None) (Test:Port Check)"
203.0.113.50 - - [27/Nov/2026:13:50:04 +0000] "GET /wp-login.php HTTP/1.1" 404 200 "-" "Mozilla/5.00 (Nikto/2.1.6) (Evasions:None) (Test:Port Check)"
203.0.113.50 - - [27/Nov/2026:13:50:05 +0000] "GET /.env HTTP/1.1" 404 200 "-" "Mozilla/5.00 (Nikto/2.1.6) (Evasions:None) (Test:Port Check)"
203.0.113.50 - - [27/Nov/2026:13:50:06 +0000] "GET /cgi-bin/test.cgi HTTP/1.1" 404 200 "-" "Mozilla/5.00 (Nikto/2.1.6) (Evasions:None) (Test:Port Check)"
```

**HTTP status code distribution**

```bash
awk '{print $9}' logs/access.log | sort | uniq -c | sort -rn | head -10
```

| Status | Requests |
|---|---:|
| `200` | 100 |
| `401` | 12 |
| `404` | 10 |
| `304` | 10 |
| `403` | 4 |
| `500` | 3 |
| `400` | 3 |

**Abnormal-status requests by source IP**

```bash
awk '$9 ~ /^(400|401|403|404|405|500|502|503)$/ {print $1}' logs/access.log | sort | uniq -c | sort -rn | head -10
```

| Source IP | Requests |
|---|---:|
| `198.51.100.23` | 12 |
| `203.0.113.50` | 10 |
| `198.51.100.7` | 8 |
| `192.168.1.31` | 1 |
| `192.168.1.22` | 1 |

Most active source IP: `198.51.100.23` (12 events).

**Scanner tools in user-agent:**

**Command:**

```bash
grep -niE 'sqlmap|nikto|nmap|masscan|gobuster|dirbuster|wpscan|hydra|acunetix' logs/access.log
```

**Output** (first 15 lines shown; 18 lines in total):

```text
1:198.51.100.7 - - [27/Nov/2026:01:13:10 +0000] "GET /admin HTTP/1.1" 403 256 "-" "sqlmap/1.7.11#stable (https://sqlmap.org)"
2:198.51.100.7 - - [27/Nov/2026:01:13:11 +0000] "GET /admin/login HTTP/1.1" 403 256 "-" "sqlmap/1.7.11#stable (https://sqlmap.org)"
3:198.51.100.7 - - [27/Nov/2026:01:13:12 +0000] "POST /login?user=admin'-- HTTP/1.1" 400 256 "-" "sqlmap/1.7.11#stable (https://sqlmap.org)"
4:198.51.100.7 - - [27/Nov/2026:01:13:13 +0000] "GET /login?id=1%20OR%201=1 HTTP/1.1" 400 256 "-" "sqlmap/1.7.11#stable (https://sqlmap.org)"
5:198.51.100.7 - - [27/Nov/2026:01:13:14 +0000] "GET /.env HTTP/1.1" 404 256 "-" "sqlmap/1.7.11#stable (https://sqlmap.org)"
6:198.51.100.7 - - [27/Nov/2026:01:13:15 +0000] "GET /.git/config HTTP/1.1" 404 256 "-" "sqlmap/1.7.11#stable (https://sqlmap.org)"
7:198.51.100.7 - - [27/Nov/2026:01:13:16 +0000] "GET /api/report?id=1' HTTP/1.1" 500 256 "-" "sqlmap/1.7.11#stable (https://sqlmap.org)"
8:198.51.100.7 - - [27/Nov/2026:01:13:17 +0000] "GET /api/report?id=1%20UNION%20SELECT%201,2 HTTP/1.1" 500 256 "-" "sqlmap/1.7.11#stable (https://sqlmap.org)"
121:203.0.113.50 - - [27/Nov/2026:13:50:01 +0000] "GET /shell.php HTTP/1.1" 404 200 "-" "Mozilla/5.00 (Nikto/2.1.6) (Evasions:None) (Test:Port Check)"
122:203.0.113.50 - - [27/Nov/2026:13:50:02 +0000] "GET /phpmyadmin/ HTTP/1.1" 404 200 "-" "Mozilla/5.00 (Nikto/2.1.6) (Evasions:None) (Test:Port Check)"
123:203.0.113.50 - - [27/Nov/2026:13:50:04 +0000] "GET /wp-login.php HTTP/1.1" 404 200 "-" "Mozilla/5.00 (Nikto/2.1.6) (Evasions:None) (Test:Port Check)"
124:203.0.113.50 - - [27/Nov/2026:13:50:05 +0000] "GET /.env HTTP/1.1" 404 200 "-" "Mozilla/5.00 (Nikto/2.1.6) (Evasions:None) (Test:Port Check)"
125:203.0.113.50 - - [27/Nov/2026:13:50:06 +0000] "GET /cgi-bin/test.cgi HTTP/1.1" 404 200 "-" "Mozilla/5.00 (Nikto/2.1.6) (Evasions:None) (Test:Port Check)"
126:203.0.113.50 - - [27/Nov/2026:13:50:08 +0000] "GET /../../etc/passwd HTTP/1.1" 400 200 "-" "Mozilla/5.00 (Nikto/2.1.6) (Evasions:None) (Test:Port Check)"
127:203.0.113.50 - - [27/Nov/2026:13:50:09 +0000] "GET /admin/ HTTP/1.1" 403 200 "-" "Mozilla/5.00 (Nikto/2.1.6) (Evasions:None) (Test:Port Check)"
```

**Requests for sensitive paths:**

**Command:**

```bash
grep -nE '(\.env|\.git|wp-login|phpmyadmin|etc/passwd|shell\.php|\.\./)' logs/access.log
```

**Output** (first 15 lines shown; 7 lines in total):

```text
5:198.51.100.7 - - [27/Nov/2026:01:13:14 +0000] "GET /.env HTTP/1.1" 404 256 "-" "sqlmap/1.7.11#stable (https://sqlmap.org)"
6:198.51.100.7 - - [27/Nov/2026:01:13:15 +0000] "GET /.git/config HTTP/1.1" 404 256 "-" "sqlmap/1.7.11#stable (https://sqlmap.org)"
121:203.0.113.50 - - [27/Nov/2026:13:50:01 +0000] "GET /shell.php HTTP/1.1" 404 200 "-" "Mozilla/5.00 (Nikto/2.1.6) (Evasions:None) (Test:Port Check)"
122:203.0.113.50 - - [27/Nov/2026:13:50:02 +0000] "GET /phpmyadmin/ HTTP/1.1" 404 200 "-" "Mozilla/5.00 (Nikto/2.1.6) (Evasions:None) (Test:Port Check)"
123:203.0.113.50 - - [27/Nov/2026:13:50:04 +0000] "GET /wp-login.php HTTP/1.1" 404 200 "-" "Mozilla/5.00 (Nikto/2.1.6) (Evasions:None) (Test:Port Check)"
124:203.0.113.50 - - [27/Nov/2026:13:50:05 +0000] "GET /.env HTTP/1.1" 404 200 "-" "Mozilla/5.00 (Nikto/2.1.6) (Evasions:None) (Test:Port Check)"
126:203.0.113.50 - - [27/Nov/2026:13:50:08 +0000] "GET /../../etc/passwd HTTP/1.1" 400 200 "-" "Mozilla/5.00 (Nikto/2.1.6) (Evasions:None) (Test:Port Check)"
```

> **My observation:** 32 requests returned 400/401/403/404/500; the rest of the traffic is normal 200/304 browsing from `192.168.1.x`. `198.51.100.7` sent 8 requests with the `sqlmap` user-agent (SQL-injection tests such as `admin'--` and `OR 1=1`, plus `/.env` and `/.git/config`); the `/api/report?id=1'` requests returned 500, which should be checked because it may mean the injected input reached the application. `203.0.113.50` (the same IP as the SSH brute force) ran Nikto, requesting `/shell.php`, `/phpmyadmin/`, `/wp-login.php`, `/.env` and `/../../etc/passwd`, so one attacker is probing several services. `198.51.100.23` sent 12 `POST /admin/login` requests answered with 401 in about 25 seconds using `python-requests`, which is credential guessing. The two errors from `192.168.1.x` (one 404, one 500) look like normal application errors.

## 6. Finding 3 - Failed Windows logons, Event ID 4625

**Why it matters:** Event ID 4625 is a failed logon. Many failures against one account or from one IP suggest password guessing (T1110).

_Columns detected from the CSV header: EventID = column 2, source IP = column 4, account = column 3 (0 = not found). The first output line is the CSV header, so 31 lines = 30 events._

**Command:**

```bash
awk -F',' 'NR==1 || $2==4625' logs/windows_security.csv
```

**Output** (first 15 lines shown; 31 lines in total):

```text
TimeCreated,EventID,Account,SourceIP,LogonType,Detail
2026-11-27 09:12:00,4625,jsmith,10.0.0.22,2,bad_password
2026-11-27 10:03:00,4625,mkhan,10.0.0.30,2,bad_password
2026-11-27 14:20:02,4625,admin,203.0.113.77,10,bad_password
2026-11-27 14:20:06,4625,administrator,203.0.113.77,10,bad_password
2026-11-27 14:20:09,4625,administrator,203.0.113.77,10,bad_password
2026-11-27 14:20:10,4625,administrator,203.0.113.77,10,bad_password
2026-11-27 14:20:14,4625,administrator,203.0.113.77,10,bad_password
2026-11-27 14:20:17,4625,svc-backup,203.0.113.77,10,bad_password
2026-11-27 14:20:19,4625,admin,203.0.113.77,10,bad_password
2026-11-27 14:20:23,4625,admin,203.0.113.77,10,bad_password
2026-11-27 14:20:26,4625,svc-backup,203.0.113.77,10,bad_password
2026-11-27 14:20:28,4625,administrator,203.0.113.77,10,bad_password
2026-11-27 14:20:31,4625,administrator,203.0.113.77,10,bad_password
2026-11-27 14:20:33,4625,admin,203.0.113.77,10,bad_password
```

**4625 by source IP**

```bash
awk -F',' '$2==4625 {print $4}' logs/windows_security.csv | sort | uniq -c | sort -rn | head -10
```

| Source IP | Failures |
|---|---:|
| `203.0.113.77` | 28 |
| `10.0.0.30` | 1 |
| `10.0.0.22` | 1 |

Most active source IP: `203.0.113.77` (28 events).

**4625 by account**

```bash
awk -F',' '$2==4625 {print $3}' logs/windows_security.csv | sort | uniq -c | sort -rn | head -10
```

| Account | Failures |
|---|---:|
| `administrator` | 10 |
| `svc-backup` | 9 |
| `admin` | 9 |
| `mkhan` | 1 |
| `jsmith` | 1 |

Most active account: `administrator` (10 events).

> **My observation:** 30 failed logons: 28 come from `203.0.113.77` between 14:20:02 and 14:21:12 (about 70 seconds) with LogonType 10 (remote desktop) against `administrator`, `admin` and `svc-backup`. This is a password-guessing attack. The other two failures (`jsmith`, `mkhan`, from internal IPs) look like normal typing mistakes. The CSV also shows a successful logon (4624) for `administrator` from the same IP right after the failures, so the attack probably succeeded.

## 7. Finding 4 - Privilege-escalation indicators

**Why it matters:** sudo/su activity, failed sudo attempts, new admin accounts or group changes can show privilege escalation (T1548 / T1078). Windows IDs: 4672 special privileges, 4720 account created, 4728/4732/4756 added to a privileged group.

**Linux:**

**Command:**

```bash
grep -nE 'sudo:|su\[|su:|session opened for user root|NOT in sudoers|incorrect password attempts|COMMAND=' logs/auth.log
```

**Output** (first 15 lines shown; 10 lines in total):

```text
3:Nov 27 08:12:20 sungrid-srv sudo: itadmin : TTY=pts/0 ; PWD=/home/itadmin ; USER=root ; COMMAND=/usr/bin/apt update
10:Nov 27 09:48:20 sungrid-srv sudo: itadmin : TTY=pts/0 ; PWD=/home/itadmin ; USER=root ; COMMAND=/usr/bin/apt update
17:Nov 27 11:14:20 sungrid-srv sudo: itadmin : TTY=pts/0 ; PWD=/home/itadmin ; USER=root ; COMMAND=/usr/bin/apt update
24:Nov 27 11:42:20 sungrid-srv sudo: itadmin : TTY=pts/0 ; PWD=/home/itadmin ; USER=root ; COMMAND=/usr/bin/apt update
31:Nov 27 12:49:20 sungrid-srv sudo: itadmin : TTY=pts/0 ; PWD=/home/itadmin ; USER=root ; COMMAND=/usr/bin/apt update
115:Nov 27 14:07:01 sungrid-srv sudo: pam_unix(sudo:auth): authentication failure; logname=backup uid=1002 euid=0 tty=/dev/pts/1 ruser=backup rhost=  user=backup
116:Nov 27 14:07:05 sungrid-srv sudo: backup : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/home/backup ; USER=root ; COMMAND=/bin/bash
117:Nov 27 14:07:21 sungrid-srv sudo: backup : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/backup ; USER=root ; COMMAND=/bin/bash
118:Nov 27 14:07:36 sungrid-srv su[1929]: FAILED SU (to root) backup on pts/1
119:Nov 27 14:07:51 sungrid-srv su[1936]: pam_unix(su:auth): authentication failure; logname=backup uid=1002 euid=0 tty=/dev/pts/1 ruser=backup rhost=  user=root
```

**Windows:** _(first output line is the CSV header, so 5 lines = 4 events)_

**Command:**

```bash
awk -F',' 'NR==1 || $2 ~ /^(4672|4720|4728|4732|4756)$/' logs/windows_security.csv
```

**Output** (first 15 lines shown; 5 lines in total):

```text
TimeCreated,EventID,Account,SourceIP,LogonType,Detail
2026-11-27 14:21:18,4672,administrator,-,10,special_privileges_assigned
2026-11-27 14:22:47,4720,support_tmp,-,-,account_created_by_administrator
2026-11-27 14:23:07,4732,support_tmp,-,-,added_to_Administrators_group
2026-11-27 14:26:17,4672,support_tmp,-,2,special_privileges_assigned
```

> **My observation:** On Linux, after logging in, the `backup` account tried `sudo /bin/bash` and failed (3 incorrect password attempts, `user NOT in sudoers`) and then `FAILED SU (to root)` at 14:07 - an attempt to become root that did not work. On Windows, after the successful RDP logon, `administrator` received special privileges (4672 at 14:21:18), created the account `support_tmp` (4720 at 14:22:47) and added it to the Administrators group (4732 at 14:23:07). This looks like persistence through a new admin account and needs urgent action. Normal `itadmin` `sudo apt update` lines also match the `COMMAND=` filter and are expected admin activity.

## 8. Summary of findings

| # | Source | Suspicious event | Count | Initial assessment |
|---|---|---|---:|---|
| 1 | auth.log | Failed SSH logins | 90 | Password brute force; ends in a successful login for `backup` - **High** |
| 2 | access.log | Abnormal HTTP status codes | 32 | Reconnaissance, SQL-injection tests and admin-login guessing - **Medium/High** |
| 3 | access.log | Scanner tool user-agents | 18 | Automated scanners (sqlmap from 198.51.100.7, Nikto from 203.0.113.50) - **Medium** |
| 4 | Windows CSV | Failed logons (4625) | 30 | RDP brute force from 203.0.113.77, then successful logon - **High** |
| 5 | Windows CSV | Privilege/account events | 4 | New admin account `support_tmp` after the logon - **Critical** |

## 9. Recommendations

- Rate-limit or block repeated failed SSH/Windows logons (fail2ban, account lockout policy); disable root SSH login and use key-based auth.
- Put a WAF / rate limiting in front of the web server and alert on scanner user-agents and requests to `/.env`, `/.git`, admin paths.
- Alert on sudo failures and on creation/modification of privileged Windows accounts.
- Next task: turn these three patterns into Sigma rules.

## 10. Conclusion

Using only `grep` and `awk` I isolated four groups of suspicious activity in the three logs: SSH brute force, web scanning and admin-login guessing, Windows RDP brute force, and privilege-escalation activity. The same IP (`203.0.113.50`) appears in both SSH and web attacks, and two attacks ended in a successful login followed by an attempt to gain or keep admin rights. Recommended priorities: block the attacking IPs, reset the `backup` and `administrator` passwords, remove `support_tmp`, enable account lockout, use key-only SSH and add WAF/rate limiting. Because these logs are generated samples, the numbers demonstrate the method; the same commands can be run on SunGrid Solar's real logs and will be turned into Sigma rules in Task 2.

---
**Prepared by:** Musa Butt
