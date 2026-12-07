#!/usr/bin/env python3
"""Generate a realistic demo log (nginx access log + sshd auth.log) with planted attacks,
then compute the ground-truth numbers the web app must report."""
import random, datetime as dt, json, os, re

random.seed(11)
TZ = dt.timezone(dt.timedelta(hours=2))
def D(y, mo, d, h=0, mi=0, s=0): return dt.datetime(y, mo, d, h, mi, s, tzinfo=TZ)

rows = []  # (datetime, text)

UA = {
 'chrome': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
 'safari': 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1',
 'firefox': 'Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0',
 'bot': 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
 'curl': 'curl/8.5.0',
 'py': 'python-requests/2.32.3',
}

def acc(ts, ip, method, path, status, size, ua, ref='-'):
    t = ts.strftime('%d/%b/%Y:%H:%M:%S +0200')
    return (ts, f'{ip} - - [{t}] "{method} {path} HTTP/1.1" {status} {size} "{ref}" "{ua}"')

def auth(ts, msg, pid, proc='sshd'):
    head = f"{ts.strftime('%b')} {ts.day:2d} {ts.strftime('%H:%M:%S')} web-01 {proc}[{pid}]: "
    return (ts, head + msg)

# ---------------- normal web traffic ----------------
CLIENTS = [
    ('41.33.12.5', 3, 'chrome'),
    ('41.33.12.88', 2, 'safari'),
    ('156.203.44.19', 3, 'chrome'),
    ('102.40.7.3', 2, 'firefox'),
    ('41.32.99.201', 2, 'safari'),
    ('197.44.10.6', 1, 'chrome'),
    ('66.249.66.1', 1, 'bot'),
]
PATHS = [
    ('/', 200, 0.20), ('/index.php', 200, 0.12), ('/courses', 200, 0.12), ('/about', 200, 0.06),
    ('/news', 200, 0.07), ('/login.php', 200, 0.06), ('/grades.php', 200, 0.05),
    ('/assets/app.css', 200, 0.08), ('/assets/app.js', 200, 0.07), ('/assets/logo.png', 200, 0.05),
    ('/api/v1/status', 200, 0.04), ('/old/page.html', 404, 0.04), ('/favicon.ico', 404, 0.04),
]
WEIGHTS = [p[2] for p in PATHS]
def pick_path():
    return random.choices(PATHS, weights=WEIGHTS, k=1)[0]

def rate(h):
    if 1 <= h < 6: return 2
    if 6 <= h < 8: return 6
    if 8 <= h < 12: return 26
    if 12 <= h < 15: return 17
    if 15 <= h < 20: return 30
    if 20 <= h < 24: return 13
    return 4

t = D(2026, 12, 1, 8, 0, 0)
end = D(2026, 12, 3, 18, 12, 0)
while t < end:
    n = max(0, int(random.gauss(rate(t.hour), 2.2)))
    for _ in range(n):
        ts = t + dt.timedelta(seconds=random.randint(0, 3599))
        ip, _, ua = random.choices(CLIENTS, weights=[c[1] for c in CLIENTS], k=1)[0]
        path, status, _ = pick_path()
        method = 'POST' if path == '/login.php' and random.random() < 0.5 else 'GET'
        size = random.randint(180, 4800) if status == 200 else random.randint(150, 420)
        rows.append(acc(ts, ip, method, path, status, size, UA[ua]))
    t += dt.timedelta(hours=1)

# ---------------- normal ssh activity ----------------
for ts, user, ip in [
    (D(2026, 12, 1, 9, 12, 41), 'deploy', '10.0.0.14'),
    (D(2026, 12, 1, 14, 3, 8), 'admin', '10.0.0.22'),
    (D(2026, 12, 2, 9, 40, 12), 'deploy', '10.0.0.14'),
    (D(2026, 12, 2, 16, 22, 55), 'admin', '10.0.0.22'),
    (D(2026, 12, 3, 8, 55, 3), 'deploy', '10.0.0.14'),
    (D(2026, 12, 3, 15, 11, 30), 'admin', '10.0.0.22'),
]:
    rows.append(auth(ts, f'Accepted password for {user} from {ip} port {random.randint(40000,60000)} ssh2', random.randint(900, 3999)))
    rows.append(auth(ts + dt.timedelta(seconds=1), f'pam_unix(sshd:session): session opened for user {user}(uid={random.randint(1000,1001)}) by (uid=0)', random.randint(900, 3999)))

# a couple of honest typos, far apart in time
for ts, user, ip in [(D(2026, 12, 1, 14, 3, 2), 'admin', '10.0.0.22'), (D(2026, 12, 3, 15, 11, 24), 'admin', '10.0.0.22')]:
    rows.append(auth(ts, f'Failed password for {user} from {ip} port {random.randint(40000,60000)} ssh2', random.randint(900, 3999)))

# ---------------- ATTACK A: ssh brute force that succeeds ----------------
pid = 2214
t0 = D(2026, 12, 2, 3, 14, 2)
users_a = ['root', 'admin', 'oracle', 'test', 'ubuntu', 'postgres']
t = t0
for i in range(38):
    u = users_a[i % len(users_a)]
    if u in ('oracle', 'test', 'ubuntu', 'postgres') and i % 2 == 0:
        rows.append(auth(t, f'Invalid user {u} from 198.51.100.23 port {random.randint(40000,60000)}', pid))
        t += dt.timedelta(seconds=random.randint(0, 1))
    rows.append(auth(t, f'Failed password for {"invalid user " if u in ("oracle","test","ubuntu","postgres") else ""}{u} from 198.51.100.23 port {random.randint(40000,60000)} ssh2', pid))
    t += dt.timedelta(seconds=random.randint(3, 9))
rows.append(auth(t + dt.timedelta(seconds=40), 'error: maximum authentication attempts exceeded for root from 198.51.100.23 port 44221 ssh2 [preauth]', pid))
rows.append(auth(D(2026, 12, 2, 3, 21, 7), 'Accepted password for root from 198.51.100.23 port 44788 ssh2', 2288))
rows.append(auth(D(2026, 12, 2, 3, 21, 8), 'pam_unix(sshd:session): session opened for user root(uid=0) by (uid=0)', 2288))

# ---------------- ATTACK B: ssh brute force that fails ----------------
pid = 3110
t = D(2026, 12, 3, 11, 2, 10)
for i in range(14):
    rows.append(auth(t, f'Failed password for admin from 203.0.113.45 port {random.randint(40000,60000)} ssh2', pid))
    t += dt.timedelta(seconds=random.randint(4, 20))
rows.append(auth(t + dt.timedelta(seconds=6), 'Connection closed by authenticating user admin 203.0.113.45 port 52031 [preauth]', pid))

# ---------------- ATTACK C: web basic-auth brute force ----------------
t = D(2026, 12, 3, 2, 40, 5)
for i in range(25):
    rows.append(acc(t, '45.148.10.77', 'GET', '/admin/', 401, 199, UA['py']))
    if i % 6 == 0:
        rows.append(acc(t + dt.timedelta(seconds=1), '45.148.10.77', 'GET', random.choice(['/wp-login.php', '/.env', '/phpmyadmin/', '/admin/config.php']), 404, 162, UA['py']))
    t += dt.timedelta(seconds=random.randint(3, 13))
rows.append(acc(t + dt.timedelta(seconds=20), '45.148.10.77', 'GET', '/admin/', 403, 199, UA['py']))

# ---------------- ATTACK D: slow spray (must NOT be a burst) ----------------
t = D(2026, 12, 1, 10, 5, 33)
for i in range(6):
    rows.append(auth(t, f'Failed password for invalid user ftpuser from 192.0.2.99 port {random.randint(40000,60000)} ssh2', 1877))
    t += dt.timedelta(minutes=30, seconds=random.randint(-40, 40))

rows.sort(key=lambda r: r[0])
log_text = '\n'.join(r[1] for r in rows) + '\n'

# ================= reference analysis (ground truth) =================
RE_ACC = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "([A-Z]+) (\S+)[^"]*" (\d{3}) (\S+)')
RE_AUTH = re.compile(r'^([A-Z][a-z]{2})\s+(\d{1,2}) (\d{2}):(\d{2}):(\d{2}) (\S+) ([^:\[]+)\[(\d+)\]:\s*(.*)$')
MON = {m: i for i, m in enumerate(['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'])}

events = []
skipped = 0
for line in log_text.splitlines():
    if not line.strip():
        continue
    m = RE_ACC.match(line)
    if m:
        ts = dt.datetime.strptime(m.group(2)[:20], '%d/%b/%Y:%H:%M:%S')
        events.append({'src': 'web', 'ts': ts.replace(tzinfo=TZ), 'ip': m.group(1),
                       'status': int(m.group(5)), 'path': m.group(4), 'user': '',
                       'fail': int(m.group(5)) == 401, 'ok': False})
        continue
    m = RE_AUTH.match(line)
    if m:
        ts = dt.datetime(2026, MON[m.group(1)] + 1, int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)), tzinfo=TZ)
        msg = m.group(9)
        ev = {'src': 'auth', 'ts': ts, 'ip': '', 'status': 0, 'path': '', 'user': '', 'fail': False, 'ok': False}
        mm = re.search(r'Failed (?:password|publickey) for (?:invalid user )?(\S+) from (\S+)', msg)
        if mm:
            ev['fail'], ev['user'], ev['ip'] = True, mm.group(1), mm.group(2)
        else:
            mm = re.search(r'Accepted (?:password|publickey) for (\S+) from (\S+)', msg)
            if mm:
                ev['ok'], ev['user'], ev['ip'] = True, mm.group(1), mm.group(2)
            else:
                mm = re.search(r'Invalid user (\S+) from (\S+)', msg)
                if mm:
                    ev['user'], ev['ip'] = mm.group(1), mm.group(2)
        events.append(ev)
        continue
    skipped += 1

events.sort(key=lambda e: e['ts'])
WINDOW, MINF = 60, 5
by_ip = {}
for e in events:
    if e['fail'] and e['ip']:
        by_ip.setdefault(e['ip'], []).append(e)

bursts = []
for ip, lst in by_ip.items():
    lst.sort(key=lambda e: e['ts'])
    cluster = []
    def flush():
        if len(cluster) >= MINF:
            start, end = cluster[0]['ts'], cluster[-1]['ts']
            succ = [e for e in events if e['ip'] == ip and e['ok'] and start <= e['ts'] <= end + dt.timedelta(minutes=10)]
            bursts.append({'ip': ip, 'attempts': len(cluster), 'start': start.isoformat(), 'end': end.isoformat(),
                           'users': sorted({c['user'] for c in cluster if c['user']}),
                           'success_at': succ[0]['ts'].isoformat() if succ else None})
    for e in lst:
        if cluster and (e['ts'] - cluster[-1]['ts']).total_seconds() > WINDOW:
            flush(); cluster = []
        cluster.append(e)
    flush()
bursts.sort(key=lambda b: b['start'])

ip_counts = {}
for e in events:
    if not e['ip']:
        continue
    r = ip_counts.setdefault(e['ip'], {'events': 0, 'requests': 0, 'fails': 0, 'oks': 0})
    r['events'] += 1
    if e['src'] == 'web': r['requests'] += 1
    if e['fail']: r['fails'] += 1
    if e['ok']: r['oks'] += 1

web = [e for e in events if e['src'] == 'web']
expected = {
    'total_lines': len(log_text.strip().splitlines()),
    'skipped': skipped,
    'events': len(events),
    'failed_logins': sum(1 for e in events if e['fail']),
    'auth_failures': sum(1 for e in events if e['fail'] and e['src'] == 'auth'),
    'web_401': sum(1 for e in events if e['fail'] and e['src'] == 'web'),
    'successful_logins': sum(1 for e in events if e['ok']),
    'distinct_ips': len(ip_counts),
    'requests': len(web),
    'errors_4xx5xx': sum(1 for e in web if e['status'] >= 400),
    'first': events[0]['ts'].isoformat(),
    'last': events[-1]['ts'].isoformat(),
    'bursts': bursts,
    'top_ips_by_requests': sorted(ip_counts.items(), key=lambda kv: -kv[1]['requests'])[:5],
    'top_ips_by_fails': sorted(ip_counts.items(), key=lambda kv: -kv[1]['fails'])[:5],
}
expected['top_ips_by_requests'] = [[k, v] for k, v in expected['top_ips_by_requests']]
expected['top_ips_by_fails'] = [[k, v] for k, v in expected['top_ips_by_fails']]

out = os.path.dirname(os.path.abspath(__file__))
open(os.path.join(out, 'sample.log'), 'w').write(log_text)
json.dump(expected, open(os.path.join(out, 'expected.json'), 'w'), indent=1, default=str)

print('lines', expected['total_lines'], 'events', expected['events'], 'skipped', skipped)
print('failed', expected['failed_logins'], 'auth', expected['auth_failures'], 'web401', expected['web_401'])
print('ok', expected['successful_logins'], 'ips', expected['distinct_ips'], 'requests', expected['requests'])
print('bursts:')
for b in bursts:
    print('  ', b['ip'], b['attempts'], b['start'], '->', b['end'], 'success', b['success_at'])
print('top by requests', expected['top_ips_by_requests'][:3])
print('top by fails', expected['top_ips_by_fails'][:3])
