"""Build the service-connection map from live kernel state (sockets + /proc). Never runs commands that need auth."""
import os, shutil, socket, subprocess, time, psutil
import xml.etree.ElementTree as ET

ROLES = {
    "web": ("nginx", "apache2", "httpd", "caddy", "haproxy", "traefik", "envoy"),
    "db": ("mysqld", "mariadbd", "postgres", "mongod", "redis", "memcached", "mongos", "elasticsearch"),
    "app": ("gunicorn", "uvicorn", "uwsgi", "php-fpm", "node", "java", "ruby", "puma", "python", "tomcat"),
}
DB_PORTS = {3306, 5432, 6379, 27017, 11211, 1433, 9200, 1521}
WEB_PORTS = {80, 443, 8080, 8443, 8000, 3000}
UDP_PORTS = {53, 123, 161, 514, 1514, 5140}
LOOP = ("127.0.0.1", "::1")
KNOWN_LOGS = {
    "nginx": ["/var/log/nginx/access.log", "/var/log/nginx/error.log"],
    "apache2": ["/var/log/apache2/access.log", "/var/log/apache2/error.log"],
    "httpd": ["/var/log/httpd/access_log", "/var/log/httpd/error_log"],
    "mysqld": ["/var/log/mysql/error.log", "/var/log/mysqld.log"], "mariadbd": ["/var/log/mariadb/mariadb.log"],
    "postgres": ["/var/log/postgresql/postgresql.log"], "redis": ["/var/log/redis/redis-server.log", "/var/log/redis/redis.log"],
    "sshd": ["/var/log/auth.log", "/var/log/secure"],
}
FW_UNITS = ("firewalld", "ufw", "nftables", "iptables")
_fw = {"t": 0, "v": None}

def role_of(name):
    n = name.lower()
    for role, keys in ROLES.items():
        if any(k in n for k in keys): return role
    return "other"

def _display_name(p):
    name = p.name()
    if name.startswith(("python", "node", "java", "ruby", "php")):
        args = [a for a in p.cmdline()[1:] if not a.startswith("-")]
        if args: return os.path.basename(args[0])
    return name

def _xml_ports(path):
    out = set()
    try:
        for e in ET.parse(path).getroot().iter("port"):
            a, _, b = e.get("port", "").partition("-")
            lo, hi = int(a), int(b or a)
            if hi - lo <= 5000: out.update(range(lo, hi + 1))
    except Exception: pass
    return out

def _firewalld_allowed():
    """Ports allowed by the DEFAULT zone, read from firewalld's XML config files (world-readable, no commands)."""
    zone = "public"
    try:
        for l in open("/etc/firewalld/firewalld.conf"):
            if l.startswith("DefaultZone="): zone = l.split("=", 1)[1].strip()
    except OSError: pass
    zf = next((f for f in (f"/etc/firewalld/zones/{zone}.xml", f"/usr/lib/firewalld/zones/{zone}.xml") if os.path.exists(f)), None)
    if not zf: return None
    ports = _xml_ports(zf)
    try: names = [e.get("name") for e in ET.parse(zf).getroot().iter("service")]
    except Exception: names = []
    for nm in names:
        for d in ("/etc/firewalld/services", "/usr/lib/firewalld/services"):
            if os.path.exists(f"{d}/{nm}.xml"): ports |= _xml_ports(f"{d}/{nm}.xml"); break
    return ports

def firewall_info():
    """`systemctl is-active` is read-only and never prompts. (firewall-cmd/ufw/nft/iptables are NOT run: polkit password popups.)"""
    if time.time() - _fw["t"] < 60 and _fw["v"]: return _fw["v"]
    res = {"tool": None, "detail": "no active firewall detected", "allowed": None}
    if shutil.which("systemctl"):
        for unit in FW_UNITS:
            try:
                r = subprocess.run(["systemctl", "is-active", unit], capture_output=True, text=True, timeout=3, stdin=subprocess.DEVNULL)
                if r.stdout.strip() == "active":
                    res = {"tool": unit, "detail": "active", "allowed": _firewalld_allowed() if unit == "firewalld" else None}; break
            except Exception: pass
    _fw.update(t=time.time(), v=res); return res

def _local_ips():
    s = set(LOOP)
    for addrs in psutil.net_if_addrs().values():
        for a in addrs:
            if a.family in (socket.AF_INET, socket.AF_INET6): s.add(a.address.split("%")[0])
    return s

def discover():
    me, local, names, nodes, edges = os.getpid(), _local_ips(), {}, {}, {}
    inbound = {"ips": set(), "ports": set(), "count": 0}
    def is_local(ip): return ip in local or ip.startswith("127.")
    def key(pid):
        if pid not in names:
            try: names[pid] = _display_name(psutil.Process(pid))
            except Exception: names[pid] = None
        return names[pid]
    def node(k, role=None):
        return nodes.setdefault(k, {"id": k, "role": role or role_of(k), "listen": set(), "ports": set(), "exposed_ports": set(),
                                    "pids": set(), "users": set(), "logs": []})
    def edge(src, dst, kind, port=None, pair=None):
        e = edges.setdefault((src, dst), {"from": src, "to": dst, "kind": kind, "count": 0, "ports": set(), "pairs": set()})
        e["count"] += 1
        if port: e["ports"].add(port)
        if pair: e["pairs"].add(pair)
    try: conns = psutil.net_connections(kind="inet")
    except psutil.AccessDenied: conns = []
    listen_port = {}
    for c in conns:                                                   # 1) who listens where
        if not c.pid or c.pid == me or not c.laddr or not key(c.pid): continue
        tcp = c.status == psutil.CONN_LISTEN
        udp = c.type == socket.SOCK_DGRAM and not c.raddr and c.laddr.port in UDP_PORTS
        if tcp or udp:
            n = node(key(c.pid)); n["listen"].add(f"{c.laddr.ip}:{c.laddr.port}/{'tcp' if tcp else 'udp'}")
            n["ports"].add(c.laddr.port); n["pids"].add(c.pid)
            try: n["users"].add(psutil.Process(c.pid).username())
            except Exception: pass
            if c.laddr.ip not in LOOP: n["exposed_ports"].add(c.laddr.port)
            if tcp: listen_port[c.laddr.port] = n["id"]
    remote_count = 0
    for c in conns:                                                   # 2) who talks to whom
        if c.status != psutil.CONN_ESTABLISHED or not c.pid or c.pid == me or not c.raddr or not key(c.pid): continue
        k, rip, rport, lport = key(c.pid), c.raddr.ip.replace("::ffff:", ""), c.raddr.port, c.laddr.port
        pair = f"{c.laddr.ip}→{rip}"
        if lport in listen_port:                                      # inbound accepted by a local service
            if not is_local(rip): inbound["ips"].add(rip); inbound["ports"].add(lport); inbound["count"] += 1
        elif is_local(rip) and rport in listen_port and listen_port[rport] != k:
            if k not in nodes: node(k, "client")
            nodes[k]["pids"].add(c.pid); edge(k, listen_port[rport], "traffic", rport, pair)
        elif not is_local(rip) and k in nodes and nodes[k]["listen"] and remote_count < 15:
            rid = f"{rip}:{rport}"
            if rid not in nodes: remote_count += 1; node(rid, "db" if rport in DB_PORTS else "remote")
            edge(k, rid, "outbound", rport, pair)
    for n in nodes.values():
        if n["role"] == "other" and n["ports"]:                       # classify by port when name is unknown
            n["role"] = "db" if n["ports"] & DB_PORTS else "web" if n["ports"] & WEB_PORTS else "other"
        paths = set()
        for pid in n["pids"]:
            try: paths |= {f.path for f in psutil.Process(pid).open_files() if f.path.endswith((".log", "_log")) or f.path.startswith("/var/log/")}
            except Exception: pass
        for k2, lst in KNOWN_LOGS.items():
            if k2 in n["id"].lower(): paths |= {p for p in lst if os.path.exists(p)}
        n["logs"] = [{"path": p, "readable": os.access(p, os.R_OK)} for p in sorted(paths)]
    exposed = [n for n in nodes.values() if n["exposed_ports"]]
    if exposed:                                                       # internet -> firewall -> exposed services
        fw = firewall_info()
        nodes["firewall"] = {"id": "firewall", "role": "firewall", "listen": set(), "ports": set(), "exposed_ports": set(), "pids": set(),
                             "users": set(), "logs": [], "info": {"tool": fw["tool"], "detail": fw["detail"], "rules_known": fw["allowed"] is not None}}
        nodes["internet"] = {"id": "internet", "role": "external", "listen": set(), "ports": set(), "exposed_ports": set(), "pids": set(), "users": set(),
                             "logs": [], "info": {"tool": None, "detail": f"{len(inbound['ips'])} external IPs connected", "clients": sorted(inbound["ips"])[:10]}}
        edges[("internet", "firewall")] = {"from": "internet", "to": "firewall", "kind": "inbound", "count": inbound["count"], "ports": inbound["ports"], "pairs": set()}
        for n in exposed:
            ok = n["exposed_ports"] if fw["allowed"] is None else n["exposed_ports"] & fw["allowed"]
            kind = "unlisted" if not ok else "allowed" if fw["allowed"] is not None else "exposed"
            edges[("firewall", n["id"])] = {"from": "firewall", "to": n["id"], "kind": kind, "count": 0, "ports": set(ok or n["exposed_ports"]), "pairs": set()}
    for n in nodes.values():
        for f in ("listen", "ports", "exposed_ports", "pids", "users"): n[f] = sorted(n[f])
    for e in edges.values(): e["ports"], e["pairs"] = sorted(e["ports"]), sorted(e["pairs"])[:4]
    return {"nodes": list(nodes.values()), "edges": list(edges.values())}
