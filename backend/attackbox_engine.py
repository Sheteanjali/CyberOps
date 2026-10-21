"""CyberLab AttackBox: isolated in-memory training filesystem. No host shell or network."""
from __future__ import annotations
import posixpath, secrets, shlex, threading, time

_LOCK = threading.RLock()
_SESSIONS = {}
_TTL = 7200
_MAX_SESSIONS = 100
_MAX_COMMAND = 512
_HOME = '/home/analyst'

def _seed():
    return {
      '/etc/hostname': 'cyberlab-attackbox\n',
      '/etc/os-release': 'NAME="CyberLab Training OS"\nID=cyberlab\n',
      '/home/analyst/README.txt': 'Welcome to CyberLab AttackBox. This is a simulated environment, not Kali Linux.\nUse help to list supported commands.\n',
      '/home/analyst/cases/phishing-email.txt': 'Subject: Urgent account verification\nFrom: alerts@micros0ft-auth.example\nReply-To: security@account-recovery.example\nURL: https://login-microsoft365-security.example/verify\n',
      '/home/analyst/cases/web-access.log': '192.0.2.10 GET /index.html 200\n198.51.100.23 POST /login 401\n198.51.100.23 POST /login 401\n',
      '/home/analyst/cases/incident.json': '{"case":"CL-001","severity":"medium","source":"training","status":"open"}\n',
      '/home/analyst/notes.txt': 'Remember: inspect the sender domain and validate links independently.\n',
    }

def _clean():
    now=time.monotonic()
    for sid,s in list(_SESSIONS.items()):
        if now-s['created']>_TTL: _SESSIONS.pop(sid,None)

def start(lab_id=None):
    with _LOCK:
        _clean()
        if len(_SESSIONS)>=_MAX_SESSIONS: raise ValueError('AttackBox session limit reached')
        sid=secrets.token_urlsafe(24)
        _SESSIONS[sid]={'created':time.monotonic(),'cwd':_HOME,'files':_seed(),'dirs':{'/','/home','/home/analyst','/home/analyst/cases','/etc'},'history':[],'lab_id':lab_id}
        return {'session_id':sid,'cwd':_HOME,'mode':'simulated','isolation':'in-memory','lab_id':lab_id,'message':'AttackBox ready. No host commands or external network access.'}

def _session(sid):
    _clean()
    s=_SESSIONS.get(sid)
    if s is None: raise ValueError('AttackBox session not found or expired')
    return s

def _path(s,p):
    if not p: return s['cwd']
    if p=='~': return _HOME
    if p.startswith('~/'): p=_HOME+p[1:]
    return posixpath.normpath(posixpath.join(s['cwd'],p))

def _ls(s,p):
    target=_path(s,p)
    if target in s['files']: return posixpath.basename(target)
    if target not in s['dirs']: return 'ls: no such file or directory: '+p
    prefix=target.rstrip('/')+'/'
    return '  '.join(sorted({v[len(prefix):].split('/')[0] for v in list(s['files'])+list(s['dirs']) if v.startswith(prefix)}))

def execute(sid,command):
    if not isinstance(command,str) or len(command)>_MAX_COMMAND: raise ValueError('Invalid command length')
    if any(c in command for c in ('\x00','\n','\r')): raise ValueError('Multiline commands are not supported')
    with _LOCK:
        s=_session(sid)
        try: args=shlex.split(command)
        except ValueError: return {'output':'Syntax error: unmatched quote','cwd':s['cwd']}
        if not args: return {'output':'','cwd':s['cwd']}
        cmd=args[0]; argv=args[1:]
        s['history'].append(command)
        s['history']=s['history'][-50:]
        output=''
        if cmd=='help': output='Available: help, pwd, ls, cd, cat, head, grep, find, echo, whoami, hostname, uname, date, history, clear, reset, ip, ifconfig, nmap (training only)'
        elif cmd=='pwd': output=s['cwd']
        elif cmd=='whoami': output='analyst'
        elif cmd=='hostname': output='cyberlab-attackbox'
        elif cmd=='uname': output='CyberLab Training OS (simulated)'
        elif cmd=='date': output=time.strftime('%Y-%m-%d %H:%M:%S UTC',time.gmtime())
        elif cmd=='history': output='\n'.join(f'{i+1}  {v}' for i,v in enumerate(s['history']))
        elif cmd=='clear': output=''
        elif cmd=='reset':
            s['files']=_seed();s['dirs']={'/','/home','/home/analyst','/home/analyst/cases','/etc'};s['cwd']=_HOME;output='Training filesystem reset.'
        elif cmd=='echo': output=' '.join(argv)
        elif cmd=='ls': output=_ls(s,argv[-1] if argv and not argv[-1].startswith('-') else '.')
        elif cmd=='cd':
            p=_path(s,argv[0] if argv else '~')
            if p in s['dirs']: s['cwd']=p
            else: output='cd: no such directory: '+(argv[0] if argv else '~')
        elif cmd in ('cat','head'):
            if not argv: output=f'{cmd}: missing file operand'
            else:
                p=_path(s,argv[-1]);content=s['files'].get(p)
                output=('\n'.join(content.splitlines()[:10]) if cmd=='head' else content.rstrip('\n')) if content is not None else f'{cmd}: file not found'
        elif cmd=='grep':
            if len(argv)<2: output='Usage: grep PATTERN FILE'
            else:
                content=s['files'].get(_path(s,argv[-1]));output='\n'.join(line for line in (content or '').splitlines() if argv[0].lower() in line.lower()) if content is not None else 'grep: file not found'
        elif cmd=='find':
            target=_path(s,argv[0] if argv else '.')
            output='\n'.join(sorted(p for p in list(s['dirs'])+list(s['files']) if p==target or p.startswith(target.rstrip('/')+'/')))
        elif cmd in ('ip','ifconfig'):
            output='Network interfaces are simulated. No host or guest IP is exposed.\nlo 127.0.0.1/8 (training fixture)'
        elif cmd=='nmap': output='nmap: live scanning disabled. This AttackBox uses fictional training targets only.'
        else: output=f'{cmd}: unsupported simulated command (type help)'
        return {'output':output[:16000],'cwd':s['cwd'],'mode':'simulated'}

def status(sid):
    with _LOCK:
        s=_session(sid)
        return {'cwd':s['cwd'],'mode':'simulated','files':len(s['files']),'lab_id':s['lab_id']}

def release(sid):
    with _LOCK: return {'released':_SESSIONS.pop(sid,None) is not None}
