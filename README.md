# Log Analyzer

Read a server log the way an analyst does, in the browser. Drop in an Apache/Nginx access log or a Linux `auth.log`, and the page turns thousands of lines into a short report: who failed to log in, which IPs are hitting you, where a brute-force attack starts and stops, and what traffic looked like over time.

One HTML file. No frameworks, no build step, no server, no network calls. Everything is parsed in the browser, so the log never leaves the machine it is opened on.

**Live:** https://yousef220.github.io/log-analyzer/

![Log Analyzer: summary and timeline after loading the demo log](screenshot.png)

## What the page shows

| Section | What it answers |
| --- | --- |
| Summary | How many events, how many failed logins, how many bursts, how many sources, error rate, and a one-line verdict |
| Traffic over time | Events per time bucket with failed logins drawn in red on top |
| Brute-force bursts | One row per attack: source IP, attempts, start, end, users tried, and whether a login succeeded afterwards |
| Source IPs | The busiest IPs and the IPs with the most failures |
| Every event | The full parsed log, with a search box and click-an-IP-to-filter |

The window and the failure threshold of the burst rule are editable on the page, so the same log can be read with a strict or a loose rule.

## Try it

1. Open the live link (or `index.html` from this repo, directly from disk).
2. Press **Load the demo log (attack inside)**.

`sample.log` is 1,127 lines of a made-up university web server over three days, mixing Nginx access lines and `sshd` lines. Three attacks are planted in it:

- `198.51.100.23` fires 38 failed SSH logins in under four minutes, then **succeeds as root**.
- `45.148.10.77` makes 25 requests to `/admin/` that all return 401 (HTTP basic-auth guessing), mixed with probes for `/wp-login.php` and `/.env`.
- `203.0.113.45` fires 14 failed SSH logins and never gets in.
- A fourth address, `192.0.2.99`, fails 6 times spread over three hours. It is a deliberate control: it must **not** be reported as a burst, because the failures are far apart.

You can also drop your own log file on the page, or paste lines into the paste box.

## Log formats it reads

Apache / Nginx `combined` access log:

```
41.33.12.5 - - [01/Dec/2026:08:00:44 +0200] "GET /assets/app.js HTTP/1.1" 200 1635 "-" "Mozilla/5.0 ..."
```

Linux `auth.log` (Debian/Ubuntu style `sshd` lines):

```
Dec  2 03:14:02 web-01 sshd[2214]: Failed password for root from 198.51.100.23 port 44112 ssh2
Dec  2 03:21:07 web-01 sshd[2288]: Accepted password for root from 198.51.100.23 port 44788 ssh2
```

Both formats can sit in the same file. Anything the parser does not recognise is counted as a skipped line and shown in the summary, so a log in a different format fails loudly instead of quietly reporting zero.

## How the detection works

**Failed login.** An `sshd` line that says `Failed password` or `Failed publickey`, a `pam` `authentication failure` line, or an access-log response with status `401`. `Invalid user ... from ...` lines are kept as context but are not counted, because `sshd` logs both an `Invalid user` line and a `Failed password for invalid user` line for the same attempt.

**Successful login.** `Accepted password` / `Accepted publickey`. This is what turns a burst from a nuisance into an incident.

**Brute-force burst.** Failures are grouped per source IP. Two failures belong to the same group while the gap between them is no longer than the window (60 s by default). A group with at least `min` failures (5 by default) is reported as a burst. Overlapping attempts merge into one row, so 38 attempts over four minutes is one attack, not 38. If a successful login from that IP happens within ten minutes of the burst ending, the row is flagged `SUCCESS after burst`.

**Timeline.** The bucket size follows the span of the log: 1 minute for short logs, 15 minutes up to 36 hours, 1 hour up to 8 days, 1 day beyond that.

## Files

| File | What it is |
| --- | --- |
| `index.html` | The whole application: HTML, CSS and JavaScript in one file, demo log included |
| `sample.log` | The demo log, also downloadable from the page |
| `gen-sample.py` | The script that generated `sample.log`, with the attack timetable and the expected numbers in it |
| `screenshot.png` | The app after loading the demo log |
| `README.md` | This file |

## Notes and limits

- `auth.log` lines carry no year and no timezone. The parser assumes the current year and the browser's local timezone; access-log lines use the offset written in the line.
- IPv4 addresses are what the sample uses. IPv6 addresses parse as opaque strings.
- `401` is treated as a failed login, which suits basic-auth-protected paths. A site that returns `200` with an error page on a bad password (WordPress, for example) will not be counted by that rule.
- The page reads files up to whatever the browser can hold in memory. A 200 MB log will be slow; a few hundred thousand lines is comfortable.

## Author

Yousef Mohamed Elsayed
