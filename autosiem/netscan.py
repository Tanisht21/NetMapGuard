"""Network discovery: find hosts/VMs on the LAN, identify their services and work out how web -> app -> db are chained.
Unprivileged and dependency-free (TCP connect probes, ping, ARP cache, reverse DNS, NetBIOS). Results stay in memory only.
Only scan networks you own or are authorised to test."""
import asyncio, ipaddress, os, re, resource, shutil, socket, ssl, struct, time
from collections import defaultdict
import psutil
from .discovery import role_of, _local_ips, _display_name

PORT_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios",
    143: "imap", 389: "ldap", 443: "https", 445: "smb", 465: "smtps", 587: "smtp-submission", 636: "ldaps", 873: "rsync", 993: "imaps",
    995: "pop3s", 1433: "mssql", 1521: "oracle", 1883: "mqtt", 2049: "nfs", 2181: "zookeeper", 2375: "docker-api", 2379: "etcd",
    3000: "http-alt", 3128: "squid", 3306: "mysql", 3389: "rdp", 5000: "http-alt", 5432: "postgresql", 5601: "kibana", 5672: "amqp",
    5900: "vnc", 5984: "couchdb", 5985: "winrm", 6379: "redis", 6443: "kubernetes-api", 7001: "weblogic", 7687: "neo4j", 8000: "http-alt",
    8008: "http-alt", 8009: "ajp", 8080: "http-alt", 8081: "http-alt", 8086: "influxdb", 8088: "http-alt", 8443: "https-alt",
    8888: "http-alt", 9000: "http-alt", 9042: "cassandra", 9090: "http-alt", 9092: "kafka", 9200: "elasticsearch",
    9300: "elasticsearch-transport", 9443: "https-alt", 10250: "kubelet", 11211: "memcached", 15672: "rabbitmq-mgmt",
    26257: "cockroachdb", 27017: "mongodb", 33060: "mysqlx",
}
SCAN_PORTS = sorted(PORT_NAMES)
ALIVE_PORTS = (22, 80, 443, 445, 135, 139, 3389, 21, 25, 53, 23, 3306, 5432, 6379, 8080, 5900)
TLS_PORTS = {443, 465, 636, 993, 995, 5986, 6443, 8443, 9443, 10250}
DB_NAMES = {"mysql", "mariadb", "mysqlx", "postgresql", "redis", "memcached", "mongodb", "mssql", "oracle", "cassandra", "couchdb",
            "elasticsearch", "elasticsearch-transport", "influxdb", "neo4j", "cockroachdb"}
DB_PORTS = {p for p, n in PORT_NAMES.items() if n in DB_NAMES}
MGMT_PORTS = {2375, 2379, 5601, 6443, 10250, 15672}          # http-speaking, but admin/infra rather than a web tier
APP_PORTS = {3000, 5000, 8000, 8008, 8081, 8888, 9000}
HTTPISH = {"http", "https", "http-alt", "https-alt"}
WEB_RE = re.compile(r"nginx|apache|httpd|iis|caddy|lighttpd|haproxy|traefik|envoy|openresty|litespeed|varnish|squid", re.I)
APP_RE = re.compile(r"gunicorn|uvicorn|werkzeug|express|node|tomcat|coyote|jetty|kestrel|puma|unicorn|passenger|waitress|cherrypy|"
                    r"tornado|flask|django|php|jboss|wildfly|weblogic|glassfish|go-http|python|ruby|undertow|cowboy|hypercorn|daphne", re.I)
TIER = {"web": 0, "app": 1, "db": 2, "other": 3}
OUI = {"00:50:56": "VMware", "00:0c:29": "VMware", "00:05:69": "VMware", "00:1c:14": "VMware", "08:00:27": "VirtualBox",
       "52:54:00": "QEMU/KVM", "00:15:5d": "Hyper-V", "00:16:3e": "Xen", "bc:24:11": "Proxmox", "00:1c:42": "Parallels"}
VM_HINTS = ("vmware", "virtualbox", "kvm", "qemu", "xen", "bochs", "virtual machine", "amazon ec2", "google compute", "hvm", "openstack", "parallels")
MAX_HOSTS = int(os.environ.get("AUTOSIEM_MAX_HOSTS", "1024"))
OWN_PID = os.getpid()
AGENT_TTL = 60                                                   # seconds of silence before an agent counts as offline
PING = shutil.which("ping")

# ---------------------------------------------------------------- service identification (pure functions, unit-tested)

def _hdr(head, name):
    m = re.search(rb"(?im)^" + name + rb":[ \t]*(.+?)\r?$", head)
    return m.group(1).decode("latin-1", "replace").strip() if m else ""

def identify(port, banner=b"", resp=b"", tls=False):
    """Work out what runs on an open port. banner = bytes the server volunteered, resp = its reply to our HTTP GET.
    Returns {"name","product","title","role"}; role is web | app | db | other."""
    name, product, title, server, powered = PORT_NAMES.get(port, "tcp"), "", "", "", ""
    b, txt = banner[:512], banner[:512].decode("latin-1", "replace")
    http = resp[:5] == b"HTTP/"
    if txt.startswith("SSH-"):
        name, product = "ssh", re.split(r"[\r\n]", txt.split("-", 2)[2])[0].replace("_", " ", 1)
    elif len(b) > 8 and b[4] == 10 and re.match(rb"\d+\.\d+\.\d+", b[5:]):          # MySQL/MariaDB handshake packet
        ver = b[5:].split(b"\0")[0].decode("latin-1", "replace")
        name, product = ("mariadb" if "mariadb" in ver.lower() else "mysql"), ver
    elif txt.startswith("220") and re.search(r"ftp", txt, re.I): name, product = "ftp", txt[4:].splitlines()[0][:60]
    elif txt.startswith("220"): name, product = "smtp", txt[4:].splitlines()[0][:60]
    elif txt.startswith("+OK"): name, product = "pop3", txt[3:].splitlines()[0].strip()[:60]
    elif txt.startswith("* OK"): name, product = "imap", txt[4:].splitlines()[0].strip()[:60]
    elif http:
        head, _, body = resp.partition(b"\r\n\r\n")
        server, powered = _hdr(head, b"Server"), _hdr(head, b"X-Powered-By")
        product = server or powered
        m = re.search(rb"(?is)<title[^>]*>(.*?)</title>", body)
        title = re.sub(r"\s+", " ", m.group(1).decode("utf-8", "replace")).strip()[:80] if m else ""
        if port not in DB_PORTS and port not in MGMT_PORTS: name = "https" if tls else "http"
    elif re.match(rb"(-(ERR|DENIED|NOAUTH|MISCONF|WRONGTYPE)|\+PONG)", resp): name = "redis"
    elif resp.startswith(b"ERROR"): name = "memcached"
    elif b"frontend protocol" in resp: name = "postgresql"
    elif b"MongoDB" in resp: name = "mongodb"
    elif resp.startswith(b"AMQP"): name = "amqp"
    if name in DB_NAMES: role = "db"
    elif http and port not in MGMT_PORTS:
        if APP_RE.search(server): role = "app"
        elif WEB_RE.search(server): role = "web"
        elif APP_RE.search(powered) or port in APP_PORTS: role = "app"
        else: role = "web"
    elif name == "ajp": role = "app"
    elif not http and name in HTTPISH and port not in MGMT_PORTS: role = "app" if port in APP_PORTS else "web"
    else: role = "other"
    return {"name": name, "product": product, "title": title, "role": role}

def _cert_cn(der):
    i = der.rfind(b"\x55\x04\x03")                                  # last commonName in a DER cert = the subject's
    if i < 0 or i + 5 >= len(der): return None
    s = der[i + 5:i + 5 + der[i + 4]].decode("utf-8", "ignore")
    return s if re.fullmatch(r"[A-Za-z0-9*._-]{2,253}", s) else None

def parse_nbstat(data):
    """First workstation name from a NetBIOS node-status reply, or None."""
    try:
        n = data[56]
        for i in range(n):
            e = data[57 + i * 18:57 + i * 18 + 18]
            if e[15] == 0 and not (e[16] & 0x80): return e[:15].decode("latin-1").strip() or None
    except (IndexError, ValueError): pass
    return None

NBSTAT = b"\xab\xcd\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x20" + b"CK" + b"A" * 30 + b"\x00\x00\x21\x00\x01"

def _nbns(ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1)
    try: s.sendto(NBSTAT, (ip, 137)); return parse_nbstat(s.recvfrom(1024)[0])
    except OSError: return None
    finally: s.close()

# ---------------------------------------------------------------- grouping + dependency logic (pure functions, unit-tested)

def build_services(ip, raw, listeners=(), own_ips=(), agent=False):
    """raw = per-port results from the external scan; listeners = [(port, pid, process, loopback_only, bind_ip, label)] read from INSIDE the host
    (this machine's sockets, or an agent's report). A service seen only from inside gets an `exposure`:
    loopback = bound to 127.0.0.1 only, filtered = listening on the network but the scan cannot reach it (firewall), unprobed = port not in scan list.
    Web/app ports run by the same product (nginx on 80+443) collapse into one node."""
    mine = {"0.0.0.0", "::", "127.0.0.1", "::1", ip, *own_ips}
    by = {s["port"]: {**s, "exposure": "open"} for s in raw}
    for port, pid, pname, loop, bind, label in listeners:
        if bind.split("%")[0] not in mine: continue                              # bound to some other address: not this host's service
        if pid == OWN_PID and not agent: by.pop(port, None); continue
        s = by.get(port)
        if s is None:
            known = PORT_NAMES.get(port)
            if known in DB_NAMES: r = "db"
            elif known and known not in HTTPISH: r = "other"                      # e.g. ssh stays ssh whatever process owns it
            else:
                r = role_of(pname)
                if r == "other": r = "web" if port in (80, 443, 8080, 8443) else "app" if port in APP_PORTS else "other"
            exp = "loopback" if loop else ("filtered" if port in SCAN_PORTS else "unprobed") if agent else "open"
            s = by[port] = {"port": port, "name": known or "tcp", "product": "", "title": "", "role": r, "tls": False, "exposure": exp}
        s["process"] = pname
        s["product"] = s["product"] or label or pname
    out, groups = [], {}
    for p in sorted(by):
        s = by[p]; key = (s["role"], s["product"], s["exposure"]) if s["role"] in ("web", "app") and s["product"] else None
        if key and key in groups:
            g = groups[key]; g["ports"].append(p); g["tls"] = g["tls"] or s.get("tls", False)
            if s["name"] not in g["name"].split("/"): g["name"] += "/" + s["name"]
            g["title"] = g["title"] or s.get("title", ""); continue
        g = {"id": f"{ip}:{p}", "ports": [p], "name": s["name"], "product": s["product"], "title": s.get("title", ""), "role": s["role"],
             "tls": s.get("tls", False), "exposure": s["exposure"], "local_only": s["exposure"] == "loopback", "process": s.get("process", "")}
        out.append(g)
        if key: groups[key] = g
    return out

def observed_links(hosts, sources):
    """Real connections. sources = one entry per machine we can see inside (this host, plus every agent):
    {"ip": host ip, "ips": all its addresses, "listen": [(port, pid)], "est": [(lport, rip, rport, pid)]}.
    A client connection made by a process that also serves a port on that machine (nginx -> mysql, even over loopback) becomes service -> service."""
    by_ip = {}
    for h in hosts:
        by_ip[h["ip"]] = h
        for i in h.get("ips", ()): by_ip.setdefault(i, h)
    role = {s["id"]: s["role"] for h in hosts for s in h["services"]}
    pmap = {h["ip"]: {p: s["id"] for s in h["services"] for p in s["ports"]} for h in hosts}
    out = {}
    for src in sources:
        me = by_ip.get(src["ip"])
        if not me: continue
        lports, pid_ports = {p for p, _ in src["listen"]}, defaultdict(set)
        for p, pid in src["listen"]:
            if pid: pid_ports[pid].add(p)
        for lport, rip, rport, pid in src["est"]:
            if not pid or lport in lports: continue                               # server side of a connection, or process unknown
            rip = rip.replace("::ffff:", "")
            dh = me if (rip in src["ips"] or rip.startswith("127.")) else by_ip.get(rip)
            dst = pmap.get(dh["ip"], {}).get(rport) if dh else None
            srcs = sorted((pmap[me["ip"]][p] for p in pid_ports.get(pid, ()) if p in pmap[me["ip"]] and pmap[me["ip"]][p] != dst),
                          key=lambda x: (TIER[role[x]], x))
            if not dst or not srcs or role[srcs[0]] == "other" or role[dst] == "other": continue
            l = out.setdefault((srcs[0], dst), {"from": srcs[0], "to": dst, "kind": "observed", "count": 0,
                                               "why": "real TCP connection seen on " + (me.get("name") or me["ip"])})
            l["count"] += 1
    return list(out.values())

def infer_links(hosts, observed=()):
    """Tier logic: web -> app -> db (web -> db when there is no app tier). A source prefers a target tier on its own VM,
    otherwise it links to the nearest database/app VMs. Sources that already have a real (observed) link are left alone."""
    svcs = [(h["ip"], s) for h in hosts for s in h["services"] if s["role"] in ("web", "app", "db")]
    W = [x for x in svcs if x[1]["role"] == "web"]; A = [x for x in svcs if x[1]["role"] == "app"]; D = [x for x in svcs if x[1]["role"] == "db"]
    links = {(l["from"], l["to"]): dict(l) for l in observed}
    has_out = {l["from"] for l in observed}
    num = lambda ip: int(ipaddress.ip_address(ip))
    def link(srcs, dsts):
        for sip, s in srcs:
            if s["id"] in has_out: continue
            same = [d for d in dsts if d[0] == sip]
            tg = same or sorted(dsts, key=lambda d: abs(num(d[0]) - num(sip)))[:4]
            for dip, d in tg:
                if (s["id"], d["id"]) not in links:
                    links[(s["id"], d["id"])] = {"from": s["id"], "to": d["id"], "kind": "inferred", "count": 0,
                        "why": "same VM" if dip == sip else "tier order " + s["role"] + " → " + d["role"] + " (not confirmed by traffic)"}
    for w in W:                                                       # web: own database first (LAMP-style VM), else app tier, else any db
        sameD = [d for d in D if d[0] == w[0]]
        link([w], sameD if sameD and not any(a[0] == w[0] for a in A) else A or D)
    if A: link(A, D)
    return list(links.values())

# ---------------------------------------------------------------- host / network helpers

def read_arp():
    out = {}
    try:
        for l in open("/proc/net/arp").read().splitlines()[1:]:
            p = l.split()
            if len(p) >= 4 and p[2] == "0x2" and p[3] != "00:00:00:00:00:00": out[p[0]] = p[3].lower()
    except OSError: pass
    return out

def default_gateways():
    gws = set()
    try:
        for l in open("/proc/net/route").read().splitlines()[1:]:
            p = l.split()
            if p[1] == "00000000" and int(p[3], 16) & 2: gws.add(socket.inet_ntoa(struct.pack("<L", int(p[2], 16))))
    except (OSError, IndexError, ValueError): pass
    return gws

def local_ifaces():
    out = {}
    for addrs in psutil.net_if_addrs().values():
        mac = next((a.address.lower() for a in addrs if a.family == getattr(psutil, "AF_LINK", -1) and a.address), None)
        if mac == "00:00:00:00:00:00": mac = None
        for a in addrs:
            if a.family == socket.AF_INET: out[a.address] = mac
    return out

def target_networks(subnets=None):
    """Subnets to scan. Auto = every up IPv4 private interface network (clamped to /24 if larger than /22). User-supplied ranges must be private."""
    if isinstance(subnets, str): subnets = [s for s in re.split(r"[,\s]+", subnets) if s]
    nets = []
    if subnets:
        for s in subnets:
            n = ipaddress.ip_network(s, strict=False)
            if n.version != 4: raise ValueError(f"{n}: only IPv4 is supported")
            if not (n.is_private or os.environ.get("AUTOSIEM_ALLOW_PUBLIC")):
                raise ValueError(f"{n} is not a private range. Set AUTOSIEM_ALLOW_PUBLIC=1 only if you are authorised to scan it.")
            nets.append(n)
    else:
        stats = psutil.net_if_stats()
        for ifname, addrs in psutil.net_if_addrs().items():
            if ifname in stats and not stats[ifname].isup: continue
            for a in addrs:
                if a.family != socket.AF_INET or not a.netmask: continue
                ip = ipaddress.ip_address(a.address)
                if ip.is_loopback or ip.is_link_local or not ip.is_private: continue
                n = ipaddress.ip_network(f"{a.address}/{a.netmask}", strict=False)
                nets.append(n if n.prefixlen >= 22 else ipaddress.ip_network(f"{a.address}/24", strict=False))
    uniq = []
    for n in sorted(set(nets), key=lambda n: n.prefixlen):
        if not any(n.subnet_of(u) for u in uniq): uniq.append(n)
    if not uniq: raise ValueError("no private IPv4 network found - pass a subnet such as 192.168.1.0/24")
    if sum(n.num_addresses for n in uniq) > MAX_HOSTS: raise ValueError(f"too many addresses (limit {MAX_HOSTS}); use a smaller subnet")
    return uniq

def vm_kind(mac, is_local):
    vendor = OUI.get((mac or "")[:8])
    if (mac or "").startswith("02:42:"): return "container", "Docker"
    if vendor: return "vm", vendor
    if is_local:
        for f in ("product_name", "sys_vendor"):
            try:
                v = open(f"/sys/class/dmi/id/{f}").read().strip()
                if any(h in v.lower() for h in VM_HINTS): return "vm", v
            except OSError: pass
    return "host", None

def _local_conns():
    """(listeners, established) from this machine's sockets; plain tuples so the logic above stays pure."""
    try: conns = psutil.net_connections(kind="inet")
    except psutil.AccessDenied: return [], []
    names, listen, est = {}, [], []
    for c in conns:
        if c.status == psutil.CONN_LISTEN and c.laddr:
            if c.pid and c.pid not in names:
                try: pr = psutil.Process(c.pid); names[c.pid] = (pr.name(), _display_name(pr))
                except Exception: names[c.pid] = ("", "")
            n, lab = names.get(c.pid, ("", ""))
            listen.append((c.laddr.port, c.pid, n, c.laddr.ip in ("127.0.0.1", "::1"), c.laddr.ip, lab))
        elif c.status == psutil.CONN_ESTABLISHED and c.raddr and c.laddr:
            est.append((c.laddr.port, c.raddr.ip, c.raddr.port, c.pid))
    return listen, est

# ---------------------------------------------------------------- scanner

class NetScanner:
    def __init__(self):
        self.hosts, self.observed, self.subnets, self._links = {}, [], None, None
        self.listen, self.est = [], []
        self.interval = int(os.environ.get("AUTOSIEM_SCAN_INTERVAL", "300"))
        self.concurrency = int(os.environ.get("AUTOSIEM_SCAN_CONCURRENCY", "200"))
        self.state = {"status": "idle", "phase": "", "done": 0, "total": 0, "started": 0, "finished": 0, "error": None, "subnets": []}
        self._wake = asyncio.Event()
        try:
            soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            resource.setrlimit(resource.RLIMIT_NOFILE, (min(hard, max(soft, self.concurrency * 4 + 256)), hard))
        except (ValueError, OSError): pass

    # ---- public API
    def request(self, subnets=None):
        """Validate and queue a scan now (optionally with custom subnets)."""
        if self.state["status"] == "scanning": raise RuntimeError("a scan is already running")
        target_networks(subnets)                                       # raises ValueError on bad input
        self.subnets = subnets or None; self._wake.set()

    def snapshot(self):
        if self._links is None: self._links = infer_links(list(self.hosts.values()), self.observed)
        hide = {"raw", "agent_listen", "agent_est"}
        hosts = [{k: v for k, v in h.items() if k not in hide} for h in sorted(self.hosts.values(), key=lambda h: int(ipaddress.ip_address(h["ip"])))]
        return {"state": dict(self.state), "hosts": hosts, "links": self._links}

    async def refresh_local(self):
        """Called every few seconds: re-read this machine's sockets, expire silent agents, recompute observed links."""
        self.listen, self.est = await asyncio.to_thread(_local_conns)
        now = time.time()
        for h in self.hosts.values():
            a = h.get("agent")
            if a and a["online"] and now - a["ts"] > AGENT_TTL: a["online"] = False
            if h["is_local"] or a: self._finalize(h)
        self._refresh_observed()

    def ingest(self, rep, client_ip):
        """An agent's report from inside a VM: its real listening sockets (loopback / firewalled included) and outbound connections."""
        def ok_ip(v):
            try: ipaddress.ip_address(v); return True
            except (ValueError, TypeError): return False
        def port(v): return v if isinstance(v, int) and 0 < v <= 65535 else None
        def pid(v): return v if isinstance(v, int) and v > 0 else None
        client_ip = client_ip.replace("::ffff:", "")
        ips = {i for i in (rep.get("ips") or []) if isinstance(i, str) and ok_ip(i)}
        if ok_ip(client_ip): ips.add(client_ip)
        listen = [(port(l.get("port")), pid(l.get("pid")), str(l.get("process") or "")[:64], str(l.get("bind") or "")[:64].startswith(("127.", "::1")),
                   str(l.get("bind") or "")[:64], str(l.get("label") or "")[:80])
                  for l in (rep.get("listen") or [])[:1000] if isinstance(l, dict) and port(l.get("port"))]
        est = [(port(e.get("lport")), str(e.get("rip") or "")[:64], port(e.get("rport")), pid(e.get("pid")))
               for e in (rep.get("est") or [])[:2000] if isinstance(e, dict) and port(e.get("lport")) and port(e.get("rport")) and ok_ip(e.get("rip"))]
        h = next((h for h in self.hosts.values() if h["ip"] in ips or ips & set(h.get("ips", ()))), None)
        if h is None:                                                          # a VM the scan did not find (everything filtered): still show it
            ip = client_ip if ok_ip(client_ip) else sorted(ips)[0]
            mac = read_arp().get(ip); kind, vendor = vm_kind(mac, False)
            h = self.hosts[ip] = {"id": mac or ip, "ip": ip, "mac": mac, "name": None, "name_source": None, "vendor": vendor, "kind": kind,
                                  "is_local": False, "gateway": False, "last_seen": time.time(), "raw": [], "services": []}
        host = str(rep.get("hostname") or "")[:128]
        if host and (not h["name"] or not host.lower().startswith("localhost")): h["name"], h["name_source"] = host, "agent"
        h["ips"] = sorted(ips)
        h["agent"] = {"hostname": host, "os": str(rep.get("os") or "")[:120], "ts": time.time(), "online": True}
        h["agent_listen"], h["agent_est"] = listen, est
        self._finalize(h); self._refresh_observed()

    def _refresh_observed(self):
        hosts, srcs = list(self.hosts.values()), []
        local = next((h for h in hosts if h["is_local"]), None)
        if local: srcs.append({"ip": local["ip"], "ips": _local_ips(), "listen": [(l[0], l[1]) for l in self.listen], "est": list(self.est)})
        for h in hosts:
            a = h.get("agent")
            if a and a["online"]:
                srcs.append({"ip": h["ip"], "ips": set(h.get("ips", ())) | {h["ip"]}, "listen": [(l[0], l[1]) for l in h["agent_listen"]], "est": h["agent_est"]})
        self.observed = observed_links(hosts, srcs); self._links = None

    async def run(self):
        await asyncio.sleep(1)
        while True:
            try: await self.scan()
            except Exception as e: self.state.update(status="idle", phase="", error=str(e))
            try: await asyncio.wait_for(self._wake.wait(), self.interval or None)
            except asyncio.TimeoutError: pass
            self._wake.clear()

    # ---- internals
    def _finalize(self, h):
        a = h.get("agent")
        lst = self.listen if h["is_local"] else (h.get("agent_listen") or () if a and a["online"] else ())
        h["services"] = build_services(h["ip"], h["raw"], lst, h.get("ips", ()), agent=not h["is_local"])
        self._links = None

    async def _open(self, ip, port, timeout=0.8):
        async with self.sem:
            try:
                _, w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout); w.close(); return "open"
            except ConnectionRefusedError: return "closed"                 # a RST still proves the host is up
            except (asyncio.TimeoutError, OSError): return None

    async def _ping(self, ip):
        if not PING: return False
        async with self.ping_sem:
            try:
                p = await asyncio.create_subprocess_exec(PING, "-c", "1", "-W", "1", ip, stdin=asyncio.subprocess.DEVNULL,
                                                         stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
                try: return await asyncio.wait_for(p.wait(), 3) == 0
                except asyncio.TimeoutError: p.kill(); return False
            except Exception: return False

    async def _probe(self, ip, port):
        """Connect to an open port, listen for a banner, then (only if the server stays silent) send one HTTP GET."""
        tls, ctx = port in TLS_PORTS, None
        if tls: ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        base = {"port": port, "tls": tls, "cert_name": None}
        async def rd(r, t):
            try: return await asyncio.wait_for(r.read(4096), t)
            except (asyncio.TimeoutError, OSError, ssl.SSLError): return b""
        async with self.sem:
            try: r, w = await asyncio.wait_for(asyncio.open_connection(ip, port, ssl=ctx, server_hostname="" if tls else None), 2)
            except Exception: return {**base, **identify(port, tls=False)}
            try:
                if tls:
                    so = w.get_extra_info("ssl_object")
                    try: base["cert_name"] = _cert_cn(so.getpeercert(binary_form=True) or b"") if so else None
                    except Exception: pass
                banner, resp = await rd(r, 0.5), b""
                if not banner:
                    w.write(f"GET / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: AutoSIEM\r\nConnection: close\r\n\r\n".encode())
                    try: await asyncio.wait_for(w.drain(), 1)
                    except Exception: pass
                    resp = await rd(r, 1.0)
                    if resp[:5] == b"HTTP/" and b"\r\n\r\n" not in resp: resp += await rd(r, 0.3)
                return {**base, **identify(port, banner, resp, tls)}
            finally:
                try: w.close()
                except Exception: pass

    async def _scan_host(self, ip, ifaces, gws, seen):
        loop = asyncio.get_running_loop()
        res = await asyncio.gather(*[self._open(ip, p) for p in SCAN_PORTS])
        ports = [p for p, r in zip(SCAN_PORTS, res) if r == "open"]
        raw = list(await asyncio.gather(*[self._probe(ip, p) for p in ports]))
        is_local = ip in ifaces
        name, src = None, None
        async def ex(fn, *a, t=2.5):
            try: return await asyncio.wait_for(loop.run_in_executor(None, fn, *a), t)
            except Exception: return None
        if is_local: name, src = socket.gethostname(), "hostname"
        else:
            rd = await ex(socket.gethostbyaddr, ip)
            if rd and rd[0] != ip: name, src = rd[0], "reverse DNS"
            if not name and ({139, 445} & set(ports)):
                nb = await ex(_nbns, ip, t=1.5)
                if nb: name, src = nb, "NetBIOS"
            if not name:
                cn = next((s["cert_name"] for s in raw if s.get("cert_name")), None)
                if cn: name, src = cn, "TLS certificate"
        mac = ifaces.get(ip) if is_local else read_arp().get(ip)
        kind, vendor = vm_kind(mac, is_local)
        h = {"id": mac or ip, "ip": ip, "mac": mac, "name": name, "name_source": src, "vendor": vendor, "kind": kind, "is_local": is_local,
             "gateway": ip in gws, "last_seen": time.time(), "raw": raw, "services": []}
        old = self.hosts.get(ip, {})
        for k in ("agent", "agent_listen", "agent_est", "ips"):                 # a rescan must not forget what an agent told us
            if k in old: h[k] = old[k]
        if old.get("agent") and old.get("name_source") == "agent": h["name"], h["name_source"] = old["name"], "agent"
        self._finalize(h); self.hosts[ip] = h; seen.add(ip); self.state["done"] += 1

    async def scan(self):
        nets = target_networks(self.subnets)
        ips = [str(a) for n in nets for a in (list(n.hosts()) or [n.network_address])]
        ifaces, gws, st = local_ifaces(), default_gateways(), self.state
        ips = list(dict.fromkeys(ips + [ip for ip in ifaces if any(ipaddress.ip_address(ip) in n for n in nets)]))
        mine = sorted((ip for ip in ifaces if ip in ips), key=lambda ip: (ip.startswith("127."), ip))   # this machine may have several IPs: show it once
        ips = [ip for ip in ips if ip not in mine[1:]]
        self.sem, self.ping_sem = asyncio.Semaphore(self.concurrency), asyncio.Semaphore(32)
        st.update(status="scanning", phase="finding hosts", done=0, total=len(ips), started=time.time(), error=None, subnets=[str(n) for n in nets])
        alive = set(ip for ip in ips if ip in ifaces)
        async def disc(ip):
            if ip not in alive:
                r = await asyncio.gather(*[self._open(ip, p) for p in ALIVE_PORTS], self._ping(ip))
                if r[-1] or any(x in ("open", "closed") for x in r[:-1]): alive.add(ip)
            st["done"] += 1
        await asyncio.gather(*[disc(ip) for ip in ips])
        alive |= {ip for ip in read_arp() if ip in set(ips)}              # hosts that drop every probe but still answer ARP
        order = sorted(alive, key=lambda ip: int(ipaddress.ip_address(ip)))
        st.update(phase="identifying services", done=0, total=len(order))
        seen = set()
        await asyncio.gather(*[self._scan_host(ip, ifaces, gws, seen) for ip in order])
        self.hosts = {ip: h for ip, h in self.hosts.items() if ip in seen or h.get("agent")}   # a scan replaces the old picture; agent VMs stay
        self._links = None
        st.update(status="idle", phase="", finished=time.time())
