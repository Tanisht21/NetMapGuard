"""Network discovery: service identification, web->app->db placement, and a real scan of 3 'VMs' (127.0.0.2/3/4) with live sockets."""
import asyncio
import pytest
from fastapi.testclient import TestClient
from autosiem import netscan
from autosiem.netscan import identify, build_services, infer_links, observed_links, parse_nbstat, NBSTAT

HTTP = lambda server="", extra="", body="": (f"HTTP/1.1 200 OK\r\n{'Server: '+server+chr(13)+chr(10) if server else ''}{extra}\r\n\r\n{body}").encode()
MYSQL = b"\x4a\x00\x00\x00\x0a8.0.36-0ubuntu0.22.04.1\x00\x01\x00\x00\x00abcdefgh\x00"

def test_identify_services():
    assert identify(22, b"SSH-2.0-OpenSSH_9.2p1 Debian-2\r\n") == {"name": "ssh", "product": "OpenSSH 9.2p1 Debian-2", "title": "", "role": "other"}
    r = identify(3306, MYSQL); assert (r["name"], r["role"], r["product"]) == ("mysql", "db", "8.0.36-0ubuntu0.22.04.1")
    assert identify(3306, b"\x4a\x00\x00\x00\x0a5.5.5-10.11.6-MariaDB\x00\x01")["name"] == "mariadb"
    assert identify(6379, resp=b"-ERR unknown command 'GET'\r\n")["name"] == "redis"
    assert identify(5432, resp=b"E\x00\x00\x00\x50SFATAL\x00unsupported frontend protocol 18245.13365")["name"] == "postgresql"
    r = identify(80, resp=HTTP("nginx/1.24.0", body="<title>Shop</title>")); assert (r["role"], r["title"]) == ("web", "Shop")
    assert identify(8080, resp=HTTP("Apache-Coyote/1.1"))["role"] == "app"                 # Tomcat is an app server, not a web front-end
    assert identify(80, resp=HTTP("Apache/2.4.57 (Debian)", "X-Powered-By: PHP/8.2\r\n"))["role"] == "web"
    assert identify(5000, resp=HTTP("Werkzeug/3.0 Python/3.11"))["role"] == "app"
    assert identify(9200, resp=HTTP(body="{}"))["role"] == "db"                              # elasticsearch speaks HTTP but is a data tier
    assert identify(15672, resp=HTTP("Cowboy"))["role"] == "other"                           # admin UI, not part of the web tier
    assert identify(443, tls=True)["role"] == "web"                                          # silent https still counts as web

def test_nbstat_parse():
    data = bytearray(56) + bytes([2]) + b"WINSRV01       \x00\x04\x00" + b"WORKGROUP      \x00\x84\x00"
    assert parse_nbstat(bytes(data)) == "WINSRV01"

def test_ports_of_same_product_merge():
    raw = [{"port": p, "name": n, "product": "nginx/1.24", "title": "", "role": "web", "tls": p == 443} for p, n in ((80, "http"), (443, "https"))]
    raw.append({"port": 3306, "name": "mysql", "product": "8.0", "title": "", "role": "db", "tls": False})
    s = build_services("10.0.0.5", raw)
    assert [(x["ports"], x["role"]) for x in s] == [([80, 443], "web"), ([3306], "db")] and s[0]["name"] == "http/https"

def host(ip, *svc, local=False):
    return {"ip": ip, "is_local": local, "services": [{"id": f"{ip}:{p}", "ports": [p], "role": r, "name": r, "product": ""} for p, r in svc]}

def test_database_is_placed_after_web():
    # co-located web+db: link stays on the same VM even though another db exists elsewhere
    hs = [host("10.0.0.2", (80, "web"), (3306, "db")), host("10.0.0.9", (5432, "db"))]
    L = {(l["from"], l["to"]) for l in infer_links(hs)}
    assert L == {("10.0.0.2:80", "10.0.0.2:3306")}
    # web VM + separate db VM
    L = {(l["from"], l["to"]): l["kind"] for l in infer_links([host("10.0.0.2", (443, "web")), host("10.0.0.3", (5432, "db"))])}
    assert L == {("10.0.0.2:443", "10.0.0.3:5432"): "inferred"}
    # with an app tier: web -> app -> db, never web -> db
    L = {(l["from"], l["to"]) for l in infer_links([host("10.0.0.2", (80, "web")), host("10.0.0.3", (8000, "app")), host("10.0.0.4", (3306, "db"))])}
    assert L == {("10.0.0.2:80", "10.0.0.3:8000"), ("10.0.0.3:8000", "10.0.0.4:3306")}
    # LAMP-style VM (web + db together) keeps its own database even when an app tier exists elsewhere
    L = {(l["from"], l["to"]) for l in infer_links([host("10.0.0.5", (80, "web"), (5432, "db")), host("10.0.0.3", (8000, "app")), host("10.0.0.4", (3306, "db"))])}
    assert ("10.0.0.5:80", "10.0.0.5:5432") in L and ("10.0.0.5:80", "10.0.0.3:8000") not in L and ("10.0.0.3:8000", "10.0.0.5:5432") in L
    assert infer_links([host("10.0.0.2", (22, "other"), (3306, "db"))]) == []                # no web, nothing to chain

def test_observed_connection_beats_inference():
    hs = [host("10.0.0.2", (80, "web"), local=True), host("10.0.0.3", (3306, "db")), host("10.0.0.4", (5432, "db"))]
    src = [{"ip": "10.0.0.2", "ips": {"10.0.0.2"}, "listen": [(80, 100)], "est": [(51000, "10.0.0.4", 5432, 100), (80, "1.2.3.4", 55555, 100)]}]
    obs = observed_links(hs, src)
    assert [(l["from"], l["to"], l["kind"]) for l in obs] == [("10.0.0.2:80", "10.0.0.4:5432", "observed")]   # inbound client on :80 ignored
    L = {(l["from"], l["to"]): l["kind"] for l in infer_links(hs, obs)}
    assert L == {("10.0.0.2:80", "10.0.0.4:5432"): "observed"}                                # web already has a real link: no guessed 10.0.0.3

def test_agent_reveals_internal_and_firewalled_services():
    # scan only saw ssh; the agent inside the VM also reports mysql (loopback) and python http.server:9000 (firewalled) and nginx:80 -> mysql
    raw = [{"port": 22, "name": "ssh", "product": "OpenSSH 9.9", "title": "", "role": "other", "tls": False}]
    L = [(22, 1, "sshd", False, "0.0.0.0", "sshd"), (3306, 2, "mysqld", True, "127.0.0.1", "mysqld"), (9000, 3, "python3", False, "0.0.0.0", "http.server"),
         (80, 4, "nginx", False, "0.0.0.0", "nginx"), (22, 1, "sshd", False, "10.9.9.9", "sshd")]       # last one is bound to a different IP: ignored
    S = {s["ports"][0]: s for s in build_services("10.0.0.4", raw, L, agent=True)}
    assert (S[22]["exposure"], S[22]["product"]) == ("open", "OpenSSH 9.9")
    assert (S[3306]["role"], S[3306]["exposure"]) == ("db", "loopback")
    assert (S[9000]["name"], S[9000]["role"], S[9000]["exposure"], S[9000]["product"]) == ("http-alt", "app", "filtered", "http.server")
    assert (S[80]["role"], S[80]["exposure"]) == ("web", "filtered")                                  # in scan list but unreachable => firewall
    hs = [{"ip": "10.0.0.4", "is_local": False, "name": "centos", "services": list(S.values())}]
    obs = observed_links(hs, [{"ip": "10.0.0.4", "ips": {"10.0.0.4"}, "listen": [(80, 4), (3306, 2)], "est": [(40000, "127.0.0.1", 3306, 4)]}])
    assert [(l["from"], l["to"]) for l in obs] == [("10.0.0.4:80", "10.0.0.4:3306")]                  # nginx -> mysql seen over loopback, inside the VM

def test_scanner_ingest_and_staleness():
    async def main():
        sc = netscan.NetScanner()
        sc.hosts["10.0.0.4"] = {"id": "10.0.0.4", "ip": "10.0.0.4", "mac": None, "name": None, "name_source": None, "vendor": None, "kind": "host",
                                "is_local": False, "gateway": False, "last_seen": 0, "raw": [], "services": []}
        rep = {"hostname": "centos-db", "ips": ["10.0.0.4"], "listen": [{"port": 3306, "bind": "127.0.0.1", "pid": 2, "process": "mysqld", "label": "mysqld"},
               {"port": "bad", "bind": "x"}, "junk"], "est": [{"lport": 1, "rip": "not-an-ip", "rport": 2, "pid": 3}]}
        sc.ingest(rep, "10.0.0.4"); sc.ingest({"hostname": "new-vm", "listen": []}, "10.0.0.77")          # unknown VM still appears
        snap = sc.snapshot(); H = {h["ip"]: h for h in snap["hosts"]}
        assert H["10.0.0.4"]["name"] == "centos-db" and H["10.0.0.4"]["agent"]["online"]
        assert [(s["name"], s["exposure"]) for s in H["10.0.0.4"]["services"]] == [("mysql", "loopback")] and "10.0.0.77" in H
        assert "agent_listen" not in H["10.0.0.4"]                                                      # internals not sent to the browser
        sc.hosts["10.0.0.4"]["agent"]["ts"] -= 120; await sc.refresh_local()                            # agent silent > 60s
        assert not sc.hosts["10.0.0.4"]["agent"]["online"] and sc.hosts["10.0.0.4"]["services"] == []
    asyncio.run(main())

def test_agent_endpoint_needs_token():
    import autosiem.app as A
    with TestClient(A.app):
        c = TestClient(A.agent_app); body = {"hostname": "vm1", "ips": ["10.1.1.1"], "listen": [], "est": []}
        assert c.post("/api/agent/report", json=body).status_code == 401
        assert c.post("/api/agent/report", json=body, headers={"X-Token": "wrong"}).status_code == 401
        assert c.post("/api/agent/report", content=b"{{", headers={"X-Token": A.TOKEN}).status_code == 400
        assert c.post("/api/agent/report", json=body, headers={"X-Token": A.TOKEN}).status_code == 200
        assert c.get("/agent.py").text.startswith("#!/usr/bin/env python3")
        assert any(h["name"] == "vm1" for h in A.scanner.snapshot()["hosts"])

def test_subnet_validation():
    with pytest.raises(ValueError): netscan.target_networks("8.8.8.0/24")                      # public ranges refused
    with pytest.raises(ValueError): netscan.target_networks("10.0.0.0/8")                      # too large
    assert [str(n) for n in netscan.target_networks("192.168.1.0/24, 192.168.1.0/25")] == ["192.168.1.0/24"]

def test_scan_finds_three_vms_with_services(monkeypatch):
    ports = {18080: "http-alt", 13306: "mysql", 16379: "redis"}
    monkeypatch.setattr(netscan, "PORT_NAMES", ports); monkeypatch.setattr(netscan, "SCAN_PORTS", sorted(ports))
    monkeypatch.setattr(netscan, "ALIVE_PORTS", tuple(ports)); monkeypatch.setattr(netscan, "DB_PORTS", {13306, 16379})
    async def serve(ip, port, hello=b"", reply=b""):
        async def h(r, w):
            if hello: w.write(hello); await w.drain()
            if reply:
                await r.read(100); w.write(reply); await w.drain()
            w.close()
        return await asyncio.start_server(h, ip, port)
    async def main():
        srv = [await serve("127.0.0.2", 18080, reply=HTTP("nginx/1.24.0", body="<title>Shop</title>")),
               await serve("127.0.0.3", 13306, hello=MYSQL),
               await serve("127.0.0.4", 18080, reply=HTTP("Apache/2.4.57")), await serve("127.0.0.4", 16379, reply=b"-ERR unknown command\r\n")]
        sc = netscan.NetScanner(); sc.subnets = "127.0.0.0/29"; await sc.scan(); snap = sc.snapshot()
        for s in srv: s.close()
        return snap
    snap = asyncio.run(main()); H = {h["ip"]: h for h in snap["hosts"]}
    # (all of 127/8 is local and answers with RST, so .5/.6 also count as "up" - but they run nothing)
    assert {"127.0.0.1", "127.0.0.2", "127.0.0.3", "127.0.0.4"} <= set(H) and not H["127.0.0.5"]["services"] and not H["127.0.0.6"]["services"]
    assert H["127.0.0.1"]["is_local"] and H["127.0.0.1"]["name"]                               # this host gets its real hostname
    print("HOSTS", [(h["ip"], h["id"], [(s["ports"], s["name"], s["product"], s["role"]) for s in h["services"]]) for h in snap["hosts"]])
    svc = lambda ip: {s["role"]: s for s in H[ip]["services"]}
    assert svc("127.0.0.2")["web"]["product"] == "nginx/1.24.0" and svc("127.0.0.2")["web"]["title"] == "Shop"
    assert svc("127.0.0.3")["db"]["name"] == "mysql" and svc("127.0.0.3")["db"]["product"].startswith("8.0.36")
    assert svc("127.0.0.4")["db"]["name"] == "redis" and svc("127.0.0.4")["web"]["product"] == "Apache/2.4.57"
    L = {(l["from"], l["to"]) for l in snap["links"]}
    assert ("127.0.0.4:18080", "127.0.0.4:16379") in L and ("127.0.0.4:18080", "127.0.0.3:13306") not in L   # co-located db preferred
    assert ("127.0.0.2:18080", "127.0.0.3:13306") in L                                                       # web VM -> separate db VM
    assert snap["state"]["status"] == "idle" and snap["state"]["error"] is None

def test_api_validates_subnets():
    with TestClient(__import__("autosiem.app", fromlist=["app"]).app) as c:
        assert c.post("/api/network/scan", json={"subnets": "8.8.8.0/24"}).status_code == 400
        assert "hosts" in c.get("/api/network").json()
        with c.websocket_connect("/ws") as ws: assert "network" in ws.receive_json()
