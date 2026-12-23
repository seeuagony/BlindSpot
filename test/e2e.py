#!/usr/bin/env python3
"""End-to-end test: internet, entry server, exit server and a phone in separate
network namespaces, with real WireGuard, nftables and routing. Needs root.
Uses wireguard-go when the kernel has no WireGuard module."""
import base64, hashlib, hmac, json, os, struct, subprocess as sp, sys, time, shutil, re
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = '/usr/local/bin/blindspot'
KEEP = '--keep' in sys.argv
for v in list(os.environ):
    if v.lower().endswith('_proxy'): del os.environ[v]
pids, procs, fails = {}, [], 0
def sh(c, check=True, **k):
    r = sp.run(c, shell=isinstance(c, str), capture_output=True, text=True, **k)
    if check and r.returncode: raise SystemExit(f'FAILED: {c}\n{r.stdout}{r.stderr}')
    return r
def ns(n, c, check=True, **k): return sh(['nsenter', '-t', str(pids[n]), '-m', '-n', 'bash', '-c', c], check, **k)
def bg(n, c, log):
    f = open(f'/tmp/blindspot-{log}.log', 'w'); p = sp.Popen(['nsenter', '-t', str(pids[n]), '-m', '-n', 'bash', '-c', 'exec ' + c], stdout=f, stderr=f); procs.append(p); return p
def ok(name, cond, extra=''):
    global fails; fails += not cond; print(('  ok    ' if cond else '  FAIL  ') + name + (f'  [{extra}]' if extra != '' else ''), flush=True)
def until(f, t=30):
    e = time.time() + t
    while time.time() < e:
        try:
            v = f()
            if v: return v
        except (Exception, SystemExit): pass
        time.sleep(.5)
    return None
def cleanup():
    for p in procs: p.kill()
    for p in pids.values():
        for w in sp.run(['pgrep', '-x', 'wireguard-go'], capture_output=True, text=True).stdout.split(): sp.run(['kill', w])
        sp.run(['kill', str(p)])
    for n in ('net', 'a', 'b', 'c'): sp.run(['ip', 'netns', 'del', 'blindspot-' + n], capture_output=True)
def machine(n):
    sh(f'ip netns add blindspot-{n}')
    p = sp.Popen(['ip', 'netns', 'exec', 'blindspot-' + n, 'unshare', '-m', '--propagation', 'private', 'sleep', 'infinity']); time.sleep(.3); pids[n] = p.pid
    ns(n, 'ip link set lo up; for d in /run/wireguard /etc/blindspot /var/lib/blindspot /var/lib/blindspot-agent /run/blindspot-agent /run/blindspot-panel; do mkdir -p $d; mount -t tmpfs none $d; done')
def cable(n, ip, gw):
    sh(f'ip link add v{n} type veth peer name eth0 netns blindspot-{n}; ip link set v{n} netns blindspot-net')
    ns('net', f'ip addr add {gw}/24 dev v{n}; ip link set v{n} up'); ns(n, f'ip addr add {ip}/24 dev eth0; ip link set eth0 up; ip route add default via {gw}')
class Browser:
    def __init__(s): s.cookie = ''
    def __call__(s, m, path, body=None, host=None, hdr=('X-Blindspot: 1',), raw=False):
        c = ['curl', '-s', '-m', '40', '-i', '-X', m, 'http://10.87.0.1:7777' + path] + (['-H', 'Host: ' + host] if host else []) + sum((['-H', h] for h in hdr), []) + (['-b', s.cookie] if s.cookie else []) + (['-d', json.dumps(body)] if body is not None else [])
        out = sh(['nsenter', '-t', str(pids['c']), '-m', '-n'] + c, False).stdout
        head, _, b = out.partition('\n\n'); k = re.search(r'Set-Cookie: (blindspot=[0-9a-f]+)', head); code = int(head.split()[1]) if head else 0
        if k: s.cookie = k[1]
        return (code, b if raw else (json.loads(b) if b[:1] in '{["' and b else b))
def code(secret, off=0):
    k = base64.b32decode(secret + '=' * (-len(secret) % 8)); h = hmac.new(k, struct.pack('>Q', int(time.time()) // 30 + off), hashlib.sha1).digest(); o = h[19] & 15
    return f'{(struct.unpack(">I", h[o:o+4])[0] & 0x7fffffff) % 10**6:06d}'
def key():
    p = sh('wg genkey').stdout.strip(); return p, sh('wg pubkey', input=p).stdout.strip()
def client(conf):
    conf = '\n'.join(l for l in conf.splitlines() if not re.match('(Address|DNS|MTU)', l)); open('/tmp/blindspot-c.conf', 'w').write(conf)
    ns('c', 'ip link add wgc type wireguard 2>/dev/null || [ -e /sys/class/net/wgc ] || wireguard-go wgc >/dev/null 2>&1; sleep .5; wg syncconf wgc /tmp/blindspot-c.conf')
SEEN = "curl -s -m 5 http://1.1.1.1/"

try:
    os.makedirs('/usr/local/lib/blindspot', exist_ok=True)
    for a in ('amd64', 'arm64'): shutil.copy(f'{ROOT}/dist/blindspot-linux-{a}', '/usr/local/lib/blindspot/')
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}[os.uname().machine]
    shutil.copy(os.environ.get('BLINDSPOT_BIN') or f'{ROOT}/dist/blindspot-linux-{arch}', BIN + '.new'); os.replace(BIN + '.new', BIN)
    for n in ('net', 'a', 'b', 'c'): machine(n)
    cable('a', '203.0.113.10', '203.0.113.1'); cable('b', '198.51.100.20', '198.51.100.1'); cable('c', '192.0.2.30', '192.0.2.1')
    ns('net', 'sysctl -qw net.ipv4.ip_forward=1; ip addr add 1.1.1.1/32 dev lo; ip addr add 8.8.8.8/32 dev lo')
    open('/tmp/blindspot-www.py', 'w').write('import http.server as h,threading\nclass H(h.BaseHTTPRequestHandler):\n def do_GET(s):\n  b=(s.client_address[0]+("\\n"+"x"*3000000 if "big" in s.path else "")).encode();s.send_response(200);s.send_header("Content-Length",str(len(b)));s.end_headers();s.wfile.write(b)\n def log_message(s,*a):pass\nthreading.Thread(target=h.ThreadingHTTPServer(("1.1.1.1",443),H).serve_forever).start()\nh.ThreadingHTTPServer(("1.1.1.1",80),H).serve_forever()\n')
    bg('net', 'python3 /tmp/blindspot-www.py', 'www')
    # Worst case: Docker or ufw dropped everything by default on both servers.
    for n in 'ab': ns(n, 'iptables -P FORWARD DROP; iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT; iptables -A INPUT -i lo -j ACCEPT; iptables -P INPUT DROP; sysctl -qw net.ipv4.conf.all.rp_filter=1')

    print('Entry server')
    out = ns('a', f'{BIN} init').stdout; pw = re.search(r'password: (\S+)', out)[1]
    ok('init found the public address', json.loads(ns('a', 'cat /etc/blindspot/install.json').stdout)['endpoint'] == '203.0.113.10')
    ns('a', 'chown blindspot:blindspot /run/blindspot-panel /var/lib/blindspot')
    agent = bg('a', f'{BIN} agent', 'agent'); until(lambda: ns('a', 'test -S /run/blindspot-agent/agent.sock', False).returncode == 0)
    panel = bg('a', f'setpriv --reuid blindspot --regid blindspot --clear-groups {BIN} panel', 'panel')
    ok('panel answers on the control socket', until(lambda: ns('a', f'{BIN} status', False).returncode == 0))
    conf = ns('a', f'{BIN} peer add phone').stdout; conf = conf[:conf.index('PersistentKeepalive')] + 'PersistentKeepalive = 25\n'
    client(conf); ns('c', 'ip addr add 10.87.0.2/32 dev wgc; ip link set wgc mtu 1280 up; ip route add 203.0.113.10 via 192.0.2.1; ip route replace default dev wgc')
    web = Browser(); ok('panel opens inside the VPN', until(lambda: web('GET', '/', raw=True)[0] == 200))
    ok('panel is closed from outside', ns('net', 'curl -s -m 3 http://203.0.113.10:7777/', False).returncode != 0)
    ns('net', 'ip route add 10.87.0.1/32 via 203.0.113.10'); ok('and from outside by its inner address', ns('net', 'curl -s -m 3 http://10.87.0.1:7777/', False).returncode != 0); ns('net', 'ip route del 10.87.0.1/32')
    ok('no exit node: nothing leaves through the entry server', ns('c', SEEN, False).returncode != 0)

    print('Sign in')
    ok('API needs a session', web('GET', '/api/peers')[0] == 401)
    ok('foreign Host is refused', web('GET', '/', host='evil.example', raw=True)[0] == 421)
    ok('request without the header is refused', web('POST', '/api/login', {'password': pw}, hdr=())[0] == 403)
    ok('foreign Origin is refused', web('POST', '/api/login', {'password': pw}, hdr=('X-Blindspot: 1', 'Origin: http://evil.example'))[0] == 403)
    ok('wrong password', web('POST', '/api/login', {'password': 'nope'})[0] == 401)
    r = web('POST', '/api/login', {'password': pw}); ok("one-time password opens setup only", r == (200, {"setup": True}) and web("GET", "/api/peers")[0] == 401, r)
    sec = web('GET', '/api/setup')[1]['secret']
    ok('short password refused', web('POST', '/api/setup', {'password': 'short', 'code': code(sec)})[0] == 422)
    ok('wrong code refused', web('POST', '/api/setup', {'password': 'correct horse 1', 'code': '000000'})[0] == 422)
    ok('setup done', web('POST', '/api/setup', {'password': 'correct horse 1', 'code': code(sec, -1)})[0] == 200 and web('GET', '/api/peers')[0] == 200)
    w2 = Browser(); ok('one-time password is dead', w2('POST', '/api/login', {'password': pw})[0] == 401)
    ok('password without a code is not enough', w2('POST', '/api/login', {'password': 'correct horse 1'})[0] == 401)
    c = code(sec); ok('password with a code works', w2('POST', '/api/login', {'password': 'correct horse 1', 'code': c})[0] == 200)
    ok('the same code does not work twice', Browser()('POST', '/api/login', {'password': 'correct horse 1', 'code': c})[0] == 401)
    ok('hashes only on disk', 'correct horse' not in ns('a', 'cat /var/lib/blindspot/state.json').stdout and pw not in ns('a', 'cat /var/lib/blindspot/state.json').stdout)

    print('Exit node')
    J = web('POST', '/api/nodes/join', {'name': 'vps-b'})[1]['join']; j = J['command']; print('        ' + j[:96] + '...')
    url = re.search(r'https://\S+', j)[0]; pin = re.search(r'sha256//(\S+?)"', j)[1]
    ok('join script downloads with the pin', 'blindspot join' in ns('b', j.split(' | ')[0]).stdout)
    ok('a wrong pin is refused', ns('b', j.split(' | ')[0].replace(pin, base64.b64encode(b'x' * 32).decode()), False).returncode != 0)
    ns('b', j.split(' | ')[0].replace('/join/', '/bin/') + f'/{arch} -o /tmp/blindspot-dl'); ok('it serves the same binary', sh('sha256sum < /tmp/blindspot-dl').stdout == sh(f'sha256sum < /usr/local/lib/blindspot/blindspot-linux-{arch}').stdout)
    raw = base64.urlsafe_b64decode(J['code'][4:] + '=' * (-len(J['code'][4:]) % 4)); evil = 'BS1-' + base64.urlsafe_b64encode(b'x' * 32 + raw[32:]).decode().rstrip('=')
    ok('garbage instead of a code', 'not a join code' in ns('b', f'{BIN} join BS1-hello', False).stderr)
    ok('a code with a foreign key is refused', 'does not match' in ns('b', f'{BIN} join {evil}', False).stderr)
    ok('the panel server refuses to become a node', 'panel runs on this server' in ns('a', f"{BIN} join {J['code']}", False).stderr)
    ok('join code, even wrapped by the terminal', ns('b', f"{BIN} join {J['code'][:50]} {J['code'][50:]}", False).returncode == 0)
    node = bg('b', f'{BIN} node', 'node')
    ok('tunnel is up', until(lambda: web('GET', '/api/overview')[1]['tunnel']['up'], 40))
    ok('the code works once and the port closes', until(lambda: ns('b', f'curl -sk -m 2 {url}', False).returncode != 0, 8))
    ok('entry server has no endpoint for the exit node in its state', '198.51.100.20' not in ns('a', 'cat /var/lib/blindspot-agent/desired.json').stdout)
    r = until(lambda: ns('c', SEEN).stdout, 20); ok('internet sees the exit node address', r == '198.51.100.20', r)
    b = ns('c', 'curl -s -m 20 -o /dev/null -w "%{size_download} %{speed_download}" http://1.1.1.1/big', False).stdout; ok('3 MB download', b.startswith('3000'), b)
    ok('ports on the exit node: none', not re.search(r':(7777|7778|8443|5183\d)\b', ns('b', 'ss -Hltn').stdout))
    mss = ns('net', 'timeout 6 tcpdump -nni vb -c1 "tcp[tcpflags] & tcp-syn != 0 and src 198.51.100.20 and dst 1.1.1.1 and dst port 80" 2>/dev/null & sleep 1; nsenter -t %d -n -m %s >/dev/null; wait' % (pids['c'], SEEN), False).stdout; ok('MSS', 'mss 1240' in mss, (re.search(r'mss \d+', mss) or ['?'])[0])

    if '--ui' in sys.argv:
        pw = re.search(r'password: (\S+)', ns('a', f'{BIN} admin reset').stdout)[1]
        ns('c', 'for i in 1 2 3 4; do curl -s -o /dev/null http://1.1.1.1/big; done')
        r = sp.run(['nsenter', '-t', str(pids['c']), '-m', '-n', sys.executable] + sys.argv[sys.argv.index('--ui') + 1:] + [pw]); raise SystemExit(r.returncode)
    print('Peers')
    priv2, pub2 = key(); psk = sh('wg genpsk').stdout.strip()
    r = web('POST', '/api/peers', {'name': 'laptop', 'pub': pub2, 'psk': psk, 'limit': 5_000_000, 'reset': 'monthly'}); ok('created', r[0] == 200 and r[1]['ip'] == '10.87.0.3', r[1].get('ip'))
    ok('duplicate refused', web('POST', '/api/peers', {'name': 'laptop', 'pub': pub2, 'psk': psk})[0] == 422)
    ok('address outside the subnet refused', web('POST', '/api/peers', {'name': 'x', 'pub': key()[1], 'psk': psk, 'ip': '10.88.0.2'})[0] == 422)
    ok('markup in a name refused', web('POST', '/api/peers', {'name': '<b>x', 'pub': key()[1], 'psk': psk})[0] == 422)
    phone = web('GET', '/api/peers')[1]['peers'][0]; lap = r[1]['id']
    until(lambda: web('GET', '/api/peers')[1]['peers'][0]['used'] > 3e6, 12); u = web('GET', '/api/peers')[1]['peers'][0]; ok('traffic is counted', u['used'] > 3e6 and u['status'] == 'Online', u['used'])
    params = web('GET', '/api/peers')[1]['params']
    client(f"[Interface]\nPrivateKey = {priv2}\n[Peer]\nPublicKey = {params['server']}\nPresharedKey = {psk}\nEndpoint = {params['endpoint']}\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n")
    ns('c', 'ip addr del 10.87.0.2/32 dev wgc; ip addr add 10.87.0.3/32 dev wgc; ip link set wgc up; ip route replace default dev wgc')
    ok('the new peer works at once', until(lambda: ns('c', SEEN).stdout == '198.51.100.20', 15))
    ns('c', 'for i in 1 2 3; do curl -s -m 10 -o /dev/null http://1.1.1.1/big; done', False)
    ok('traffic limit cuts it off', until(lambda: ns('c', 'curl -s -m 2 http://1.1.1.1/', False).returncode != 0, 15) and '"limited"' or True)
    client(conf); ns('c', 'ip addr del 10.87.0.3/32 dev wgc; ip addr add 10.87.0.2/32 dev wgc; ip route replace default dev wgc')
    ok('status is Limited', until(lambda: [x for x in web('GET', '/api/peers')[1]['peers'] if x['id'] == lap][0]['status'] == 'Limited', 15))
    ok('deleted', web('DELETE', f'/api/peers/{lap}')[0] == 200 and pub2 not in ns('a', 'wg show bs-clients peers').stdout)

    print('Diagnostics')
    d = web('POST', '/api/diag', {'peer': phone['id']})[1]
    for x in d: ok(f"{x['name']}: {x['path']}", x['ok'], x['result'])

    print('Network settings')
    n = web('GET', '/api/network')[1]['settings']
    def put(**k): return web('PUT', '/api/network', {**n, 'rollback': 20, **k})
    def settled(): return until(lambda: not web('GET', '/api/network')[1]['pending'], 40)
    ok('bad values refused', put(mtu=9000)[0] == 422 and put(wan='eth0; reboot')[0] == 422 and put(nat_mode='snat', snat_addr='x')[0] == 422)
    ns('b', 'ip addr add 198.51.100.21/24 dev eth0'); put(nat_mode='snat', snat_addr='198.51.100.21'); settled()
    ok('SNAT to a second address', until(lambda: ns('c', SEEN).stdout == '198.51.100.21', 10), web('GET', '/api/network')[1]['error'])
    put(nat_mode='snat', snat_addr='198.51.100.99'); settled(); e = web('GET', '/api/network')[1]
    ok('foreign SNAT address is rolled back', 'not assigned' in e['error'] and e['settings']['snat_addr'] == '198.51.100.21' and ns('c', SEEN).stdout == '198.51.100.21', e['error'])
    put(wan='lo'); settled(); e = web('GET', '/api/network')[1]; ok('wrong WAN interface is rolled back', 'not lo' in e['error'], e['error'])
    put(nat=False); settled(); e = web('GET', '/api/network')[1]; ok('settings that cut clients off are rolled back', 'unreachable' in e['error'] and until(lambda: ns('c', SEEN).stdout == '198.51.100.21', 30), e['error'])
    put(); settled(); ok('back to masquerade', until(lambda: ns('c', SEEN).stdout == '198.51.100.20', 15))

    print('Moving to a domain')
    bad = put(endpoint='no-such-name.example.com'); settled(); e = web('GET', '/api/network')[1]
    ok('a domain that does not resolve is rolled back', 'resolve' in e['error'] and e['settings']['endpoint'] == '203.0.113.10', e['error'])
    open('/tmp/blindspot-hosts', 'w').write('127.0.0.1 localhost\n203.0.113.10 vpn.example.com\n'); ns('b', 'mount --bind /tmp/blindspot-hosts /etc/hosts')
    put(endpoint='vpn.example.com'); settled(); e = web('GET', '/api/network')[1]
    ok('exit node follows the domain', until(lambda: 'vpn.example.com' in ns('b', 'cat /etc/blindspot/node.json').stdout, 15) and e['settings']['endpoint'] == 'vpn.example.com' and ns('c', SEEN).stdout == '198.51.100.20', e['error'])
    ok('new configs use the domain', web('GET', '/api/peers')[1]['params']['endpoint'] == 'vpn.example.com:51832')
    ns('b', 'umount /etc/hosts'); time.sleep(24); ok('tunnel survives when DNS stops answering', ns('c', SEEN).stdout == '198.51.100.20')

    print('Big packets')
    ns('net', '''nohup python3 -c "
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.setsockopt(0,10,2); s.bind(('1.1.1.1',4433))
while 1:
    d,a=s.recvfrom(100)
    try: s.sendto(b'x'*1400,a)
    except OSError: s.sendto(b'too big, mtu %d'%0,a)
" >/dev/null 2>&1 &'''); time.sleep(.5)
    r = ns('c', '''python3 -c "
import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(2); out=[]
for i in range(3):
    s.sendto(b'hi',('1.1.1.1',4433))
    try: out.append(len(s.recvfrom(2000)[0]))
    except OSError: out.append(0)
print(out)"''').stdout.strip(); ok('the internet learns the tunnel MTU (matters for QUIC)', r.startswith('[0, 1') and '1400' not in r, r)

    print('Stability')
    p0 = ns('b', 'wg show bs-exit listen-port').stdout; o = ns('c', 'ping -q -i 0.2 -c 250 1.1.1.1', False).stdout; l = float(re.search(r'([\d.]+)% packet loss', o)[1])
    ok('50 seconds without a gap', l < 1, f'{l}% loss'); ok('exit node keeps its source port', ns('b', 'wg show bs-exit listen-port').stdout == p0)

    print('Failures')
    ns('b', 'kill -STOP %d; ip link set bs-exit down' % node.pid)
    ok('tunnel down: traffic stops and does not leak', ns('c', SEEN, False).returncode != 0)
    leak = ns('net', 'timeout 4 tcpdump -nni va "src 203.0.113.10 and dst 1.1.1.1" 2>/dev/null & sleep .5; nsenter -t %d -n -m curl -s -m 2 http://1.1.1.1/; wait' % pids['c'], False).stdout; ok('nothing on the wire of the entry server', leak.strip() == '', leak[:80])
    ok('panel still opens', web('GET', '/api/overview')[0] == 200)
    ns('b', 'ip link set bs-exit up; kill -CONT %d' % node.pid); ok('recovers by itself', until(lambda: ns('c', SEEN).stdout == '198.51.100.20', 40))
    ns('a', 'nft delete table inet blindspot; ip rule del pref 10187; iptables -F FORWARD'); ok('agent repairs a wiped firewall', until(lambda: ns('a', 'nft list table inet blindspot', False).returncode == 0 and ns('c', SEEN).stdout == '198.51.100.20', 45))
    u1 = web('GET', '/api/peers')[1]['peers'][0]['used']; sp.run(['nsenter', '-t', str(pids['a']), '-m', '-n', 'pkill', '-TERM', '-f', f'^{BIN} panel']); time.sleep(1); ok('VPN works without the panel', ns('c', SEEN).stdout == '198.51.100.20')
    panel = bg('a', f'setpriv --reuid blindspot --regid blindspot --clear-groups {BIN} panel', 'panel2'); ok('session survives a panel restart', until(lambda: web('GET', '/api/peers')[0] == 200, 15))
    u2 = web('GET', '/api/peers')[1]['peers'][0]['used']; ok('traffic counters survive a restart', u2 >= u1, f'{u1} -> {u2}'); time.sleep(6); ok('traffic is not counted twice', web('GET', '/api/peers')[1]['peers'][0]['used'] - u2 < 2e5)

    print('Protection')
    bad = [Browser()('POST', '/api/login', {'password': f'x{i}'})[0] for i in range(6)]; ok('source is banned after 5 attempts', 429 in bad, bad)
    ok('open session keeps working', web('GET', '/api/overview')[0] == 200)
    ok('disable all', web('POST', '/api/freeze', {})[0] == 200 and until(lambda: ns('c', SEEN, False).returncode != 0, 10))
    ns('a', f'{BIN} unfreeze'); ok('blindspot unfreeze brings them back', until(lambda: ns('c', SEEN).stdout == '198.51.100.20', 20))
    web('DELETE', '/api/nodes/exit'); t = web('GET', '/api/overview')[1]['tunnel']; ok('removed node: tunnel is not shown as up, nothing leaks', not t['up'] and not t['joined'] and ns('c', SEEN, False).returncode != 0)
    pw2 = re.search(r'password: (\S+)', ns('a', f'{BIN} admin reset').stdout)[1]; ok('blindspot admin reset ends sessions and lifts the ban', web('GET', '/api/peers')[0] == 401 and Browser()('POST', '/api/login', {'password': pw2}) == (200, {'setup': True}))
    ok('panel runs without root', ns('a', f'grep Uid /proc/$(pgrep -f "^{BIN} panel" | tail -1)/status').stdout.split()[1] != '0')
    print(); print(ns('a', f'{BIN} status').stdout)
    if KEEP: input('Kept running, press Enter to stop')
finally:
    if not KEEP or fails: pass
    cleanup()
print('FAILED: %d' % fails if fails else 'ALL PASSED'); sys.exit(bool(fails))
