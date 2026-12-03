#!/usr/bin/env python3
"""DB Scan: web app that audits PostgreSQL, MySQL, Oracle and Snowflake configuration.
Run:  python dbscan.py [--host 127.0.0.1] [--port 8080]
Drivers (install only what you need): pip install psycopg2-binary pymysql oracledb snowflake-connector-python
Read-only, metadata-only checks. Credentials are used in memory for one scan and never stored or logged.
Only scan databases you own or are authorised to assess."""
import argparse, json, secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

W = {'critical': 10, 'high': 7, 'medium': 4, 'low': 1}

def val(rows, key, name='name', col='setting'):
    for r in rows:
        if r.get(name) == key:
            return r.get(col)

def eq(rows, key, want, name='name', col='setting'):
    v = val(rows, key, name, col)
    return [] if str(v).lower() in want else ['%s = %s' % (key, v)]

def active(r):
    return str(r.get('disabled')).lower() != 'true'

def le(rows, key, n, name='name', col='setting'):
    v = val(rows, key, name, col)
    return [] if str(v).isdigit() and int(v) <= n else ['%s = %s' % (key, v)]

# (id, engine, severity, category, title, facts needed, check -> list of offenders, remediation)
RULES = [
 ('PG-AUTH-001','postgresql','high','authentication','Passwords hashed with SCRAM-SHA-256',['settings'],
  lambda f: eq(f['settings'],'password_encryption',['scram-sha-256']),'Set password_encryption = scram-sha-256, reload, and have users reset passwords.'),
 ('PG-AUTH-004','postgresql','critical','authentication','No pg_hba.conf rules use trust authentication',['hba'],
  lambda f: ['line %s (%s)' % (r['line_number'], r['address']) for r in f['hba'] if r['auth_method'] == 'trust'],
  'Replace trust entries with scram-sha-256 or certificate authentication.'),
 ('PG-AUTH-005','postgresql','high','authorization','No login-capable superusers besides postgres',['roles'],
  lambda f: [r['rolname'] for r in f['roles'] if r['rolsuper'] and r['rolcanlogin'] and r['rolname'] != 'postgres'],
  'Revoke SUPERUSER from application roles; grant only the privileges needed.'),
 ('PG-NET-001','postgresql','high','encryption','TLS is enabled (ssl = on)',['settings'],
  lambda f: eq(f['settings'],'ssl',['on']),'Enable ssl with a valid server certificate and require hostssl in pg_hba.conf.'),
 ('PG-NET-002','postgresql','medium','network','Server does not listen on all interfaces',['settings'],
  lambda f: ['listen_addresses = *'] if '*' in str(val(f['settings'],'listen_addresses')) else [],
  'Restrict listen_addresses to required interfaces and firewall the port.'),
 ('PG-AUD-001','postgresql','medium','auditing','Connections are logged',['settings'],
  lambda f: eq(f['settings'],'log_connections',['on']),'Set log_connections = on.'),
 ('PG-AUD-002','postgresql','low','auditing','Disconnections are logged',['settings'],
  lambda f: eq(f['settings'],'log_disconnections',['on']),'Set log_disconnections = on.'),
 ('MY-HARD-002','mysql','medium','hardening','local_infile is disabled',['vars'],
  lambda f: eq(f['vars'],'local_infile',['off','0'],'variable_name','value'),'Set local_infile = OFF.'),
 ('MY-HARD-003','mysql','medium','hardening','secure_file_priv restricts file import/export',['vars'],
  lambda f: [] if val(f['vars'],'secure_file_priv','variable_name','value') not in ('', None) else ['secure_file_priv is empty'],
  'Set secure_file_priv to a dedicated directory (or NULL to disable).'),
 ('MY-NET-001','mysql','high','encryption','Encrypted connections are required',['vars'],
  lambda f: eq(f['vars'],'require_secure_transport',['on','1'],'variable_name','value'),'Set require_secure_transport = ON and configure TLS certificates.'),
 ('MY-AUTH-001','mysql','critical','authentication','No anonymous accounts',['users'],
  lambda f: ["''@%s" % r['host'] for r in f['users'] if r['user'] == ''],'DROP USER the anonymous accounts.'),
 ('MY-AUTH-002','mysql','critical','authentication','No accounts with an empty password',['users'],
  lambda f: ['%s@%s' % (r['user'], r['host']) for r in f['users'] if r['empty_pw'] and r['user']],'Set strong passwords or lock/drop these accounts.'),
 ('MY-AUTH-003','mysql','medium','network','No accounts allowed from any host (%)',['users'],
  lambda f: ['%s@%%' % r['user'] for r in f['users'] if r['host'] == '%'],'Restrict accounts to specific hosts or subnets.'),
 ('SF-AUTH-001','snowflake','high','authentication','Active human users have MFA',['users'],
  lambda f: [r['name'] for r in f['users'] if str(r['disabled']).lower() != 'true' and (r['type'] or 'PERSON') == 'PERSON' and not r['has_mfa']],
  'Enrol these users in MFA or enforce it with an authentication policy.'),
 ('SF-ACCESS-001','snowflake','high','authorization','ACCOUNTADMIN is held by 2 to 4 users',['admins'],
  lambda f: [] if 2 <= len({r['grantee_name'] for r in f['admins']}) <= 4 else ['%d ACCOUNTADMIN holders' % len({r['grantee_name'] for r in f['admins']})],
  'Keep ACCOUNTADMIN to a small, named set (at least two for recovery).'),
 ('SF-NET-001','snowflake','high','network','A network policy exists',['netpol'],
  lambda f: [] if f['netpol'] else ['no network policies defined'],'Create a network policy and activate it at the account level.'),
 ('SF-AUTH-002','snowflake','medium','authentication','No active users idle for more than 90 days',['users'],
  lambda f: ['%s (%s days)' % (r['name'], r['idle_days']) for r in f['users'] if active(r) and r.get('idle_days') is not None and r['idle_days'] > 90],
  'Disable or drop users that are no longer needed.'),
 ('SF-AUTH-003','snowflake','medium','authentication','Service users do not rely on passwords',['users'],
  lambda f: [r['name'] for r in f['users'] if active(r) and (r.get('type') or '') in ('SERVICE', 'LEGACY_SERVICE') and r.get('has_password')],
  'Move service users to key-pair or OAuth authentication.'),
 ('SF-AUTH-004','snowflake','medium','authentication','An authentication policy is defined',['authpol'],
  lambda f: [] if f['authpol'] else ['no authentication policies defined'],'Create an authentication policy (for example to require MFA) and attach it at account or user level. Defined is not the same as applied; confirm attachment.'),
 ('SF-AUTH-005','snowflake','medium','authentication','A password policy is defined',['passpol'],
  lambda f: [] if f['passpol'] else ['no password policies defined'],'Create a password policy (length, complexity, expiry) and attach it. Defined is not the same as applied; confirm attachment.'),
 ('SF-ACCESS-002','snowflake','high','authorization','ACCOUNTADMIN is not any active user\'s default role',['users'],
  lambda f: [r['name'] for r in f['users'] if active(r) and str(r.get('default_role')).upper() == 'ACCOUNTADMIN'],
  'Give these users a least-privilege default role and use ACCOUNTADMIN only when needed.'),
 ('SF-ACCESS-003','snowflake','medium','authorization','ACCOUNTADMIN holders have an email address',['admins'],
  lambda f: sorted({r['grantee_name'] for r in f['admins'] if not r.get('email')}),'Add an email address to every admin user for recovery and notifications.'),
 ('SF-NET-002','snowflake','high','network','A network policy is active at account level',['netparam'],
  lambda f: [] if any(str(r.get('value') or '').strip() for r in f['netparam']) else ['no account-level network policy is set'],'ALTER ACCOUNT SET NETWORK_POLICY = <policy> after testing it so you do not lock yourself out.'),
 ('SF-DATA-001','snowflake','low','data_protection','Outbound data shares are expected',['shares'],
  lambda f: ['share %s' % r.get('name') for r in f['shares'] if str(r.get('kind')).upper() == 'OUTBOUND'],'Confirm each outbound share and its consumers are intended; remove any that are not.'),
 ('SF-DATA-002','snowflake','low','data_protection','Time Travel is not disabled at account level',['ttparam'],
  lambda f: ['DATA_RETENTION_TIME_IN_DAYS = 0' for r in f['ttparam'] if str(r.get('value')).strip() == '0'],'Set a non-zero DATA_RETENTION_TIME_IN_DAYS to allow recovery from mistakes.'),
 ('SF-GOV-001','snowflake','low','hardening','At least one resource monitor exists',['resmon'],
  lambda f: [] if f['resmon'] else ['no resource monitors defined'],'Create resource monitors to cap runaway credit usage.'),
 ('OR-AUTH-001','oracle','critical','authentication','No open accounts use default passwords',['defpwd'],
  lambda f: [r['username'] for r in f['defpwd']],'Change the passwords of these accounts or lock/expire them.'),
 ('OR-AUTH-002','oracle','high','authorization','DBA role is limited to SYS and SYSTEM',['dbarole'],
  lambda f: [r['grantee'] for r in f['dbarole'] if r['grantee'] not in ('SYS', 'SYSTEM')],'Revoke DBA from these grantees and grant specific privileges instead.'),
 ('OR-AUTH-003','oracle','high','authentication','Failed-login lockout is configured (10 attempts or fewer)',['params'],
  lambda f: le(f['params'],'sec_max_failed_login_attempts',10,'name','value'),'Set SEC_MAX_FAILED_LOGIN_ATTEMPTS to 10 or lower and use profiles with FAILED_LOGIN_ATTEMPTS.'),
 ('OR-HARD-001','oracle','high','hardening','O7_DICTIONARY_ACCESSIBILITY is FALSE',['params'],
  lambda f: eq(f['params'],'o7_dictionary_accessibility',['false'],'name','value'),'Set O7_DICTIONARY_ACCESSIBILITY = FALSE and restart.'),
 ('OR-HARD-002','oracle','high','hardening','PUBLIC cannot execute UTL_FILE, UTL_HTTP, UTL_TCP or UTL_SMTP',['pubexec'],
  lambda f: ['PUBLIC EXECUTE on %s' % r['table_name'] for r in f['pubexec']],'REVOKE EXECUTE on these packages FROM PUBLIC and grant only to roles that need them.'),
 ('OR-NET-001','oracle','medium','network','Remote OS authentication is disabled',['params'],
  lambda f: eq(f['params'],'remote_os_authent',['false'],'name','value'),'Set REMOTE_OS_AUTHENT = FALSE.'),
 ('OR-AUD-001','oracle','medium','auditing','Database auditing is enabled (audit_trail)',['params'],
  lambda f: [] if str(val(f['params'],'audit_trail','name','value')).lower() not in ('none', 'false', 'none') else ['audit_trail = %s' % val(f['params'],'audit_trail','name','value')],
  'Set AUDIT_TRAIL = DB (or enable Unified Auditing policies, then review this finding manually).'),
]

COLLECT = {
 'postgresql': {'settings': 'select name, setting from pg_settings',
                'roles': 'select rolname, rolsuper, rolcanlogin from pg_roles',
                'hba': 'select line_number, auth_method, address from pg_hba_file_rules',
                'ver': "select current_setting('server_version') as v"},
 'mysql': {'vars': 'show global variables',
           'users': "select user, host, (authentication_string = '') as empty_pw from mysql.user",
           'ver': 'select version() as v'},
 'oracle': {'params': "select name, value from v$parameter where name in ('o7_dictionary_accessibility','sec_max_failed_login_attempts','audit_trail','remote_os_authent')",
            'defpwd': "select d.username from dba_users_with_defpwd d join dba_users u on u.username = d.username where u.account_status = 'OPEN'",
            'dbarole': "select grantee from dba_role_privs where granted_role = 'DBA'",
            'pubexec': "select table_name from dba_tab_privs where grantee = 'PUBLIC' and privilege = 'EXECUTE' and table_name in ('UTL_FILE','UTL_HTTP','UTL_TCP','UTL_SMTP')",
            'ver': 'select banner as v from v$version where rownum = 1'},
 'snowflake': {'users': "select name, disabled, has_mfa, type, has_password, default_role, email, coalesce(datediff('day', last_success_login, current_timestamp()), datediff('day', created_on, current_timestamp())) as idle_days from snowflake.account_usage.users where deleted_on is null",
               'admins': "select g.grantee_name, u.email from snowflake.account_usage.grants_to_users g left join snowflake.account_usage.users u on u.name = g.grantee_name and u.deleted_on is null where g.role = 'ACCOUNTADMIN' and g.deleted_on is null",
               'netpol': 'show network policies',
               'netparam': "show parameters like 'NETWORK_POLICY' in account",
               'passpol': 'show password policies in account',
               'authpol': 'show authentication policies in account',
               'shares': 'show shares',
               'ttparam': "show parameters like 'DATA_RETENTION_TIME_IN_DAYS' in account",
               'resmon': 'show resource monitors',
               'ver': 'select current_version() as v'},
}

DEMO = {'settings': [{'name': 'password_encryption', 'setting': 'md5'}, {'name': 'ssl', 'setting': 'off'},
                     {'name': 'listen_addresses', 'setting': '*'}, {'name': 'log_connections', 'setting': 'on'},
                     {'name': 'log_disconnections', 'setting': 'off'}],
        'roles': [{'rolname': 'postgres', 'rolsuper': True, 'rolcanlogin': True}, {'rolname': 'app', 'rolsuper': True, 'rolcanlogin': True}],
        'hba': [{'line_number': 5, 'auth_method': 'trust', 'address': '0.0.0.0'}, {'line_number': 9, 'auth_method': 'scram-sha-256', 'address': '10.0.0.0'}],
        'ver': [{'v': '16.2 (demo data)'}]}

def connect(e, p):
    host, user, pw, extra = p['host'], p['user'], p['password'], p.get('extra') or None
    if e == 'postgresql':
        import psycopg2
        c = psycopg2.connect(host=host, port=int(p.get('port') or 5432), user=user, password=pw,
                             dbname=extra or 'postgres', connect_timeout=10)
        c.set_session(readonly=True, autocommit=True)
        return c
    if e == 'mysql':
        import pymysql
        return pymysql.connect(host=host, port=int(p.get('port') or 3306), user=user, password=pw, connect_timeout=10, read_timeout=30)
    if e == 'oracle':
        import oracledb
        return oracledb.connect(user=user, password=pw, dsn='%s:%s/%s' % (host, p.get('port') or 1521, extra or 'ORCL'))
    if e == 'snowflake':
        import snowflake.connector as sf
        return sf.connect(account=host, user=user, password=pw, role=extra)
    raise ValueError('unsupported engine')

def run(cur, sql):
    cur.execute(sql)
    cols = [c[0].lower() for c in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]

def score(results):
    total = sum(W[r['severity']] for r in results if r['status'] in ('pass', 'fail'))
    lost = sum(W[r['severity']] for r in results if r['status'] == 'fail')
    return int(100 * (1 - lost / total) + 0.5) if total else None

def dbsat_findings(j):
    """Normalise an Oracle DBSAT JSON report. The walker is deliberately tolerant of the exact layout."""
    out = []
    def key(o, *names):
        for k, v in o.items():
            if ''.join(c for c in k.lower() if c.isalpha()) in names:
                return v
    def text(v):
        return '' if v is None else v if isinstance(v, str) else json.dumps(v)
    def walk(o, sec, k):
        if isinstance(o, list):
            for x in o:
                walk(x, sec, '')
        elif isinstance(o, dict):
            st = key(o, 'status')
            if isinstance(st, str):
                stt, sev = {'pass': ('pass', 'low'), 'high risk': ('fail', 'high'), 'medium risk': ('fail', 'medium'),
                            'low risk': ('fail', 'low')}.get(st.lower(), ('review', 'low'))
                out.append(dict(id=str(key(o, 'id', 'ruleid') or k or '?'), severity=sev, category=sec or 'dbsat',
                                title='[DBSAT] ' + text(key(o, 'summary', 'title'))[:200], status=stt,
                                evidence=[x for x in [text(key(o, 'details'))[:300]] if x],
                                fix=(text(key(o, 'remarks')) + ' ' + text(key(o, 'references'))).strip()[:400] + ' (Oracle DBSAT: %s)' % st))
                return
            for kk, v in o.items():
                walk(v, sec if kk.isdigit() else kk, kk)
    walk(j, '', '')
    return out

def import_dbsat(p):
    res = list(p.get('prev') or []) + dbsat_findings(p.get('report'))
    if not any(r['title'].startswith('[DBSAT]') for r in res):
        raise ValueError('No DBSAT findings were recognised in that file')
    return dict(engine='oracle', version=str(p.get('version') or 'DBSAT report'), score=score(res), results=res)

def scan(e, p):
    facts, errs = {}, {}
    if e == 'demo':
        e, facts = 'postgresql', DEMO
    else:
        con = connect(e, p)
        try:
            cur = con.cursor()
            for k, sql in COLLECT[e].items():
                try:
                    facts[k] = run(cur, sql)
                except Exception as x:
                    errs[k] = str(x).strip()[:160]
        finally:
            con.close()
    results = []
    for rid, eng, sev, cat, title, need, fn, fix in RULES:
        if eng != e:
            continue
        bad = [k for k in need if k in errs]
        if bad:
            st, ev = 'error', ['could not collect %s: %s' % (bad[0], errs[bad[0]])]
        else:
            try:
                ev = fn(facts)[:50]
                st = 'fail' if ev else 'pass'
            except Exception as x:
                st, ev = 'error', [str(x)[:160]]
        results.append(dict(id=rid, severity=sev, category=cat, title=title, status=st, evidence=ev, fix=fix))
    ver = (facts.get('ver') or [{}])[0].get('v', 'unknown')
    return dict(engine=e, version=str(ver), score=score(results), results=results)

PAGE = """<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>DB Scan</title><link rel=icon href="__MARK__">
<style>:root{color-scheme:light dark;--b:#8884;--ok:#1a7f37;--bad:#cf222e;--w:#9a6700}
body{font:15px system-ui,sans-serif;max-width:900px;margin:0 auto;padding:20px}
.hd{display:flex;align-items:center;gap:12px;margin-bottom:8px}.hd img{border-radius:10px}.hd h1{margin:0}.tag{letter-spacing:.12em;text-transform:uppercase;font-size:11px}h1{font-size:24px}form{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px;margin:14px 0}
label{display:flex;flex-direction:column;font-size:12px;gap:3px}input,select,button{font:inherit;padding:7px;border:1px solid var(--b);border-radius:6px;background:transparent;color:inherit}
button{cursor:pointer;font-weight:600}table{width:100%;border-collapse:collapse;margin-top:10px}td,th{border-bottom:1px solid var(--b);padding:7px;text-align:left;vertical-align:top}
.s{font-weight:700;text-transform:uppercase;font-size:11px}.pass{color:var(--ok)}.fail{color:var(--bad)}.error{color:var(--w)}.review{color:#888}
.score{font-size:40px;font-weight:700}small{opacity:.75}</style>
<div class=hd><img src="__MARK__" width=52 height=52><div><h1>DB Scan</h1><small class=tag>Scan &middot; Detect &middot; Secure</small></div></div>
<small>Read-only configuration audit. Use a least-privilege account on databases you are authorised to assess. Credentials are used once and not stored.</small>
<form id=f onsubmit="return go(event)">
<label>Engine<select name=engine id=eng onchange=lbl()><option value=postgresql>PostgreSQL</option><option value=mysql>MySQL / MariaDB</option><option value=oracle>Oracle</option><option value=snowflake>Snowflake</option><option value=demo>Demo data (no database)</option></select></label>
<label><span id=lh>Host</span><input name=host></label><label>Port<input name=port placeholder=default></label>
<label>User<input name=user autocomplete=off></label><label>Password<input name=password type=password autocomplete=off></label>
<label><span id=lx>Database</span><input name=extra></label><button>Run scan</button></form>
<details><summary>Oracle: add an Oracle DBSAT report (optional)</summary>
<small>DBSAT is Oracle's own tool and is not bundled; download it from My Oracle Support (Doc ID 2138254.1) under Oracle's license and run it where it can reach the database. Then choose its JSON report here; findings merge with the last Oracle scan. The report is sent only to this local server.<br>
<code>dbsat collect user@host:port/service out</code> &middot; <code>dbsat report -f json out</code> &middot; <code>dbsat extract out_report</code></small><br>
<input type=file id=df accept=.json></details>
<div id=out></div>
<script>
const T=new URLSearchParams(location.search).get('t')||'';let last=null;
const esc=s=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
function lbl(){const e=eng.value;lh.textContent=e=='snowflake'?'Account identifier':'Host';lx.textContent=e=='snowflake'?'Role (optional)':e=='oracle'?'Service name':'Database (optional)'}
function view(d){const c={fail:0,pass:0,error:0,review:0};d.results.forEach(r=>c[r.status]++);
return `<p><span class=score>${d.score==null?'n/a':d.score}</span> / 100 &nbsp; <b>${esc(d.engine)}</b> ${esc(d.version)} &nbsp; <span class=fail>${c.fail} failed</span>, <span class=pass>${c.pass} passed</span>, <span class=error>${c.error} errors</span>, <span class=review>${c.review} for review</span></p>
<table><tr><th>Status<th>Severity<th>Check<th>Detail</tr>`+d.results.slice().sort((a,b)=>({fail:0,review:1,error:2,pass:3}[a.status]-{fail:0,review:1,error:2,pass:3}[b.status])).map(r=>
`<tr><td class="s ${r.status}">${r.status}<td>${r.severity}<td><b>${esc(r.id)}</b> ${esc(r.title)}<td>${r.status=='pass'?'':esc(r.evidence.join('; '))+'<br><small>Fix: '+esc(r.fix)+'</small>'}</tr>`).join('')+'</table>'}
async function go(ev){ev.preventDefault();out.innerHTML='Scanning...';const b=Object.fromEntries(new FormData(f));
try{const r=await fetch('/api/scan',{method:'POST',headers:{'X-Token':T},body:JSON.stringify(b)});const d=await r.json();
if(!r.ok)throw d.error||'failed';last=d;out.innerHTML=view(d)+'<p><button type=button onclick=dl()>Download report</button></p>'}catch(x){out.innerHTML='<p class=fail>'+esc(x)+'</p>'}f.password.value='';return false}
df.onchange=e=>{const f=e.target.files[0];if(!f)return;const r=new FileReader();r.onload=async()=>{try{const o=last&&last.engine=='oracle';const res=await fetch('/api/dbsat',{method:'POST',headers:{'X-Token':T},body:JSON.stringify({report:JSON.parse(r.result),prev:o?last.results:[],version:o?last.version:'DBSAT report'})});const d=await res.json();if(!res.ok)throw d.error||'failed';last=d;out.innerHTML=view(d)+'<p><button type=button onclick=dl()>Download report</button></p>'}catch(x){out.innerHTML='<p class=fail>'+esc(x)+'</p>'}};r.readAsText(f)}
function dl(){const h='<!doctype html><meta charset=utf-8><title>DB Scan report</title><style>body{font:14px system-ui;max-width:900px;margin:20px auto}table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #ccc;padding:6px;text-align:left}.s{font-weight:700;text-transform:uppercase}.score{font-size:36px;font-weight:700}</style><img src="__MARK__" width="44" height="44" style="vertical-align:middle;border-radius:8px"> <h1 style="display:inline;vertical-align:middle">DB Scan: database security report</h1><p>Generated '+new Date().toISOString()+'</p>'+view(last);
const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([h],{type:'text/html'}));a.download='db-security-report.html';a.click()}
</script>"""

MARK = 'data:image/webp;base64,UklGRh4SAABXRUJQVlA4IBISAACwQQCdASqAAIAAPj0YikMiIaEWiscMIAPEtABakKCozxv/geZjV/77/cP2fw+FVebF0p5LPVj+nvYG/Vvzlv1V99vmL/YX9wfea9E/+89QD+6f9TrP/QA8t390vhN/t/+4/cP2ubyC/HeFv4x9F/gfy05s0Rf5R9zv0v9x/c/2b/4njr8NNRT8a/nP98/MDi9ti/1P+q9Q72S+hf5n++fvL/l+d3xAvyT/M71vvDDoB/zr+nf7L+7/lV9Mv9B/2v8j6Ffzn++/9X/GfAZ/LP6t/vf71/hfex9nX7Xez1+wquyvOTyVlzl/wZaGW1BjRVfNxBwwD8Uq1qCfxIXoM/COgalJ/9x/X3JWX//P6ekNZLedp5dA9YMjtlj2cCul4PuekZypm9wzf4pBqvj7zJxX+uSd0Xj5ZyREgoFesMl44E8O0HGGCqumiETaDY0RseMHzQUksDiC5KzJdUZ7LiGYrP1k3/EN9NTRqRn7l4Pgay9bg8opLtOKGNrpChkEWh/Nn2PZEn7EjgxDHwjAhsEiJc8mGKbLr+FiZlYDUsB2X084T2bMtKScPJal1+P/dclYoj61B8YKSbz/rC8dyzc1ZpEpf//eMeHnCTseGgZfWh7nSkjSj9ojqgZSACeYIjl3sHdFYNo0SLmeDCtdmYjE4UbhiFB3PRYwPkQWNhE2fWzq51UH8lZt8sgiWzX/aHQkd2CyrXQA/v5n2oUqVb8j33KdyHx+CIHgoo8K8LFam+WCc8BBK2aTOXHJ4D/7T+TrArM7e72fg4Bn59wZNfBFX9Te3SCeBfrfi2Rgxt8ZZRqIZp4gMAoLCrSfGlVbqNJ9016K5aqPJjR92rsMi/M4YFeoCQAuyJUv824PGWXh4F+7qmLRJ8nBjahB16M+VF9KzKQcnDI7Gs7//U02mwPzF5riqtZSlSG7TGu8C1nvvhughxv8Cu/8EB86dosjZ/RC/dKsI3QSUFnuzWVrCkR6bkxq5Ujk5uCB1PmCS+oRse8H8ZmeRcwPM/XzicOKRIdWyymtIkpcszXiCD3Bn/RkO5yU4eKfJgS4JyumTalZNw80GaAWZUp/1rPsVINwJ6X/5cyy2rL+iNdeAtbQORR0rnVs/nW+PBQpoYWjF+Jxrnf4lKLY4QGUGe/3yCeLk76Hpn+dfg/Dxp2TYXQVQrMRz8reVmNkZZZEUjTFwH3JiGzfsuwRnMTjpGL4uDK3iMrUNEN+Q/b3cE7GKxX6Xtj0whDZH4kyRHOBkN3IijvMWIV8SrjwcwhqfZywEgDrSv3/lHFjG8dXkZaMnpMii6iXoEmgh93BlpvBgn083oE2UIKTPcfdvxZxQ9698ajqMWaHMZ+u9iKYcjtVM2CFFgllsYNaB/Ye1P4p9jbb6ne3TlphJTnPa6msYOg200Hv9b0aZukDWgd96I0vxH+H0ZzcaBmUbTTF1bnntMXuzeLetxbV/sGuzhAs+nSxA6FE6hdgfbFJUcIy/RuBlFKp+Z27Hcfppmsrw+i+YfJfUZh5YwvMGNLB/brupRhZvI+ToI6BCUwcr9IFNb0SBMytex3NSJWItyo8pq22g7foJ66fDiGBy1ewIjWSiuZuJgFso3bDtkukcqd+/wt7xEKkbZapmROygnM9vH2VF+E+I5DiHGhu+R5nOSn+eoumvcAN+aDCRfrua1WGliX9JGL1/ioSb4VatbdQ/90PSYyebFu2qfC7qie3xdg3g08Z4s+jOmJy4TAgTAdHAhAEir52b7+i86utbN95jyBOAARVKsXCuaTHby9gRo7lLKqzOU5M3mQBbphTYExDP0fATNvGA4U40agbydEp7RI1T4z/+B+JIWQG2oA+kaG2ATezEfYo224b9vvNGAAnJKfwTbmN/10CZM/rDaLtR4FJdYdFwB7y9ys+YYz9kAbEcJmCaF8g4ia+zXGhcsl+TK8GjLWA3o8FfiH/oZu7t5PPcQe8UTdY8MKBt2BRgTQYLvaq4v04TCxA279NfQlT7Dscos1tCPxpSoqkr8zJTCTT816mx9BrWHtkst6icGxZlc7x9bZebpfgqu5pF3mh3buzhbPd4wZnKbKdz5M4V32Oaf+Fcp+v+JBe3NmmRDfAdluEV3I8Ezr2kBds6uSCbA4XlcrpowbZ8tsYj8lGStqkZrVZjR0+Z1ueS0pblCjtfJ0EA3mZYAejQ8SXLtbh15qbMXvGutBbjZF4dUX23e+EYw32IxWUS//H4Ey4SZKH35DQyLGDibizsNC4mvSSmKZukQ8YfY1AVLEYKqhZLZewczNFKerXKfd9iwiSooorPPcVc/0tcDi2e5xNK9x3z8O+f1i3lHlJaOLMrvr3i6gEiJ5DhwECEzr2Ku8dEmPoiOWENMyYhfg3NmIo0byynOAI3Ybb5zJk3GaByBZRKJOC1/nPqEwQG4HJ8/u96rnfDsH6yzspetG+Wu4EGDQB5NkrYMls4bHxNR0yQPeoiFMl5lJD+qPiCdDoWBcOq+vydDiNWesbxeeyu5vthu966wHwNz0LP+ESyXHW+bTf9fzONmo3Fcx8hbyYq2OUVKVQMDkH2nfd9Hn7raMiuZ+CQ735CRcJF+4NZC0m4o01rOdiu6M3oiHJ0xpUcFhMj1jwuv2bX+6PJH34TY4T0cOeGfx8gzV4xRd0VK0qJ1trPgxJbN8zEVrc5NFNv/YdBDPvOQJz1l33+tIV4hh8Ejm/iGXH2zPx5tWA57O4NVOYs1mQj4Dct6xab7C7sItxqmb1zc8cmnqvoqX4zBHcWJPPCDAL9axQ/fYnvIyxQqXMXrVQAGnOYPg7/JxWRIfpT++IR2/9xEpPjMS/8UMEm4m7b6kw3FL6qGBcv7LOaJhgUPk1D31gzLEcZvWN/yWIX/c39ThKW6h8pbe/r2cpk3NCzD3lrW+mHjPqjc4vCROyzI4nlXIu0m3ut2/EBn2B2+qx8dtQ/kB23RsD+FTXye0EP02OrUkoF/FjDZApqJIKSm6+i7w89BSxM/XSlQu6Ot+ekAg1Z9SlioXsnZCpiZvuANffkraFXVB+w9hfT9oOl5iUeAAA8Esnc033nrYvT4ImNFHQFJ1Uyko5gN43Pg1fAOPCXDD6B2h3o/Un3caoEZNzAXxL3aTzQaHw1Yzpv4dnr+TuZiMoKVnURSk+2YiEGGHsdCj0wO/EyeE5UROv/ZN93eU0UdVdyecXSMGM8Qh90m+1qaga7ijEwvqOezR4+XEfwUxP+J0GAkHvl8LP/H7w4Daus2kcisdaz4yTSO8oUGCYaMpTvboVEvNKhZeU7YZuzf0BdQ9F1paKeJGoomYyQqUV8eL+jJNzz9zieqNyY9aHeyBxrh5r/lwE30gL4mV4oNlNsMiI/zR7MAdeOEyyF5hEG2A327CJogGaTNZaHf24t+6Wk0ftSVJWcOHjT8iwXsAUOreTRCjVaH8nU39uL0tJqifqSyMxgjiD8Anl+G3arGt79ukvLjf7zk9a839fRcGJYpHePR82GVFtfMpk+wrGq+XrnlCOMs+rHj9e3vNvO81zET+B9GlEdLfU0WFL7PPLlFvzXVBjj1RI7LS3xKEsf8/sec0pVncXUe+bbpck6ucps2cTwoxytE0O2HInAoW6E1HojnN83TtW8TLxYltQYQTL92RckUG4G0hqkZDNdqtGmCz46m8cLz/MYgF9M/3P9nlzGsnD/iR2MCoKogtIxx0NCQ/CT+wbgOrDmRrJHEvB9dhnfIDkbGfKsWMye/wKhTcYCaTYrhhXf++MHiu1F8N7PHWa1on/FGhKU+M+TytBHWLr6y4x557zDNljh5cIe3ryRPC5q3Lcrv5elD7Hl5PpvDD8AEdHEzSJ1/zkL8xiL/NGux/+3gmeILkUa/HAqUdomK2UiDNqLkrIZDXiqdyYcHvpUrv4/KYCaeZCv6JOeDkqWFWf5kcwvP96G8KSRt8z6rXTDRf+T6wGCe/abzObq169ooodWaLH+sHQN2homwb6ezRcZYZ8LwZr9+VWZcurrDVPbxX15U8WJR/dqlBUvne+HmDwbD+GaFsIZzEbrL+jwybOVf9dq51qeLP52aipYAbYdy3K4QG/lZ2ES4CREEwp23fqTB74EpJc6PYfBkoyGauNX8wkv80zbuMS+rb/Tr7XH3XWjDKLdImpDRN8L/FfQKimOHL3aF1eJzA+X9W2FHA3ZgP8Z5nfya6NNAvcFV3HEBd328f8NBnv5N/ZI3RvWAkHjUUiqshQTOvH9xdv6a2AfAYKpZFSlmIAX+Inc5CAFgKt85uYksGwV+WGjoaJulpXQp/NRvmtX3yhaw8+S6JU6cBsKDLr956yn20elsNjYWKXAAK2HixbbDVvgZMFAHY9rGrWFtoam3zsD97gj9U1vsyAUeGYRc0w8SpTDfruaUr5rDRhMsy/uGX302HgOu3GvKPdhtjBcgU18zVjiN8E1lS8zPCKn5aMpShzWQDoI3pMFwe36/eUEC2TdfyZPGwRIv1hfqTlv27ylECqNKPh62ytf9q8yAClpzh7QP2yKwxYG5rueYxpgIlhbAt8o+kRBV0hemOioZO5q6EZURlKcF6O+90q+zn3eZyfNkagSFpMNge6ImAtxP4JnRRAHrR7VxbAcbvL40xCP3q5zaJTgP2Lr46eWGf95hO/5LkVweF8i8WfIqoMfX0DcYCCbtPvajHCBiPx/tGO4Y8en5uqFuPDAAf9spenYi2/tTClTAIfAcRjFAkfa6xLKh17nD/wLJOcKDkrA9/ssV/xB+Zi5mWjtBFuZQQ1pdkCRaBQO1d+y00uALM84dBHF0F9T1oPfW6k+hkYYSSiAuiEExeERYll/SFAhR6MZVINwkZN12Oc59sUXsBF0AjmAEm8Be0nAAiR3WBrfTmHinbwBM5q0g+DC8Q9g3wm+vBuJgBX67g2WMlLHioy/eWdIqTWSV/eWGs9J8uj1rGOAzcByyO4SRcrrmWXlPGH41ytdIOQwYhq6VAOO7nV9zErJrEY5NnXcmZWaRzb9yMfd/kOJYVTPwkA2srMUtBMiS1A3zUShpmpOA2PkqMDVRjjstvXIaADZmVB1BFNPrM4hh2bm/G0SOOa0COiqcw994hu5drQrcPcTBHBjJCjyy8pX43mpNPTAsK2obxk/p9wuwymp7sJdBmbjFZkvqfJj2vjFRDqJamDvpFclijV+Ot0lTFN/Dy8dKJJzRbquPoCIupp50Qqa1X5l9LdzfpNku0IyOSZugKTV2HOvbYHZFKFLhWqm+9h4oFr1eR1gbwPc/QRdzHaOyuPYib2TpAjo59CnIRZ2VK7n0CydqXIj3DLP28T+nakIMlTAOpC+ZAEw1TgADpKcGfZJNG6+oDXZ2Ojpk3fuY0o87INMu3yGzNVjI/f8gi5YQgnsHipaS4uN3Ux6NuaWQnS89F3T9+IbTYYjc//PRU7kb43u94KyhlOtkJxfL2UvBbXl3kH/4FoxdhhPn45NyIRVJ64dfdSAf3PPPKKUqbLR3dVFZiA7KPFAQZxKObUgv1fgtQLzNUjeYU1Ovt9zcrxk+dsF3NIyCKdEQ7PtuI7artMXojgxR3aRwTX7XbgCA45YigGg2IyQXabDmRZi3yliUHheBr1u/rTDjDELUGTaJiV+A3Q++wUYOnj3nSSrg/ipd1HEMJSVm/mLVShVkk7Pka8blrtfM1MHCgzoqHYhBQH9Zwpr+q8iHrcA2iYw4lWjqNGTdqiO+0uJ/4cfUhD/IKIBT4p9nSZlNoTljpqJzk744v6POUEERZ4U1SqEWzEdWIRpqU35LOO5XzMgrz520X4xVqXx/gRzkaHDF5gfH9iD9bcr+LMGt1YP75TQuyNgVuToLNpQMOQQL6CuEaapEqfLePuW5mfaIpwt4vGHDjfiUhSBDZZ2FbQa8ZtGjw03ixCDC0RwmN4Ej5BJDYvvBhFYD5Vfod8xqjsP0VTG/Lj5Aump3D0xyIJHKX1dUQZLue98MBd3/67GLdcwT2VqoEW0GKYZuEf8zzZga1+OAB7hpOOUDiF80FQUh/Wh7lSqmEP1qZstuOTbDx7ZAR2lqcuRqUxNSBwWNjHXDdx6Dxoko1Rd8rZTgi8Jzskh+ufre9r0YLhyeuWJnYOISvZVJkGJAUKOFbqEI0i5VQudoQMEDag64nHgBCd0dcFJG9fRDdqu1aH0CzhSN2YAR/gMB0W4RbJ3AAAAAA='
PAGE = PAGE.replace('__MARK__', MARK)

class H(BaseHTTPRequestHandler):
    token = ''
    def log_message(self, *a): pass
    def send(self, code, body, ctype='application/json'):
        b = body.encode()
        self.send_response(code); self.send_header('Content-Type', ctype + '; charset=utf-8')
        self.send_header('Content-Length', str(len(b))); self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Security-Policy', "default-src 'self'; img-src 'self' data:; script-src 'unsafe-inline'; style-src 'unsafe-inline'")
        self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        self.send(200, PAGE, 'text/html') if self.path.split('?')[0] == '/' else self.send(404, '{}')
    def do_POST(self):
        if self.path not in ('/api/scan', '/api/dbsat') or not secrets.compare_digest(self.headers.get('X-Token', ''), self.token):
            return self.send(403, json.dumps({'error': 'forbidden'}))
        try:
            p = json.loads(self.rfile.read(int(self.headers.get('Content-Length', 0))))
            if self.path == '/api/dbsat':
                return self.send(200, json.dumps(import_dbsat(p)))
            e = p.get('engine')
            if e != 'demo' and not (p.get('host') and p.get('user')):
                return self.send(400, json.dumps({'error': 'host and user are required'}))
            self.send(200, json.dumps(scan(e, p)))
        except ImportError as x:
            self.send(500, json.dumps({'error': 'Driver not installed: ' + str(x)}))
        except Exception as x:
            self.send(500, json.dumps({'error': 'Scan failed: ' + str(x)[:200]}))

if __name__ == '__main__':
    a = argparse.ArgumentParser(); a.add_argument('--host', default='127.0.0.1'); a.add_argument('--port', type=int, default=8080)
    a = a.parse_args(); H.token = secrets.token_urlsafe(16)
    print('Open http://%s:%d/?t=%s' % (a.host, a.port, H.token))
    ThreadingHTTPServer((a.host, a.port), H).serve_forever()
