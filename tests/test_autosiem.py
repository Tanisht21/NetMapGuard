"""Real sockets + real log file. Verifies: map from live sockets, firewall check safe, firewalld parsing, live-only ingestion, analysis (no raw lines)."""
import os, subprocess, sys, tempfile, time
from fastapi.testclient import TestClient
from autosiem import discovery
from autosiem.app import app

DB = "import socket,time\ns=socket.socket();s.setsockopt(1,2,1);s.bind(('127.0.0.1',16379));s.listen()\nc=s.accept()[0]\ntime.sleep(60)"
WEB = ("import socket,time\nl=open(%r,'a')\ns=socket.socket();s.setsockopt(1,2,1);s.bind(('0.0.0.0',18080));s.listen()\n"
       "c=socket.create_connection(('127.0.0.1',16379))\nwhile 1: time.sleep(1)")

def test_firewall_check_never_runs_privileged_tools(monkeypatch):
    calls = []; real = subprocess.run
    monkeypatch.setattr(subprocess, "run", lambda cmd, *a, **k: (calls.append(cmd[0]), real(cmd, *a, **k))[1])
    discovery._fw.update(t=0, v=None); discovery.firewall_info()
    assert not set(calls) & {"firewall-cmd", "ufw", "nft", "iptables"}, calls

def test_firewalld_xml_parse():
    f = tempfile.mktemp(suffix=".xml")
    open(f, "w").write('<zone><port port="8080" protocol="tcp"/><port port="9000-9003" protocol="tcp"/></zone>')
    assert discovery._xml_ports(f) == {8080, 9000, 9001, 9002, 9003}

def test_live_map_and_analysis():
    d = tempfile.mkdtemp(); log = os.path.join(d, "web_svc.log")
    open(log, "w").write("".join('5.5.5.5 - - [x] "GET / HTTP/1.1" 500 1 "-" "-"\n' for _ in range(15)))   # OLD lines: must be ignored
    open(d + "/db_svc.py", "w").write(DB); open(d + "/web_svc.py", "w").write(WEB % log)
    procs = [subprocess.Popen([sys.executable, d + "/db_svc.py"])]; time.sleep(0.7)
    procs.append(subprocess.Popen([sys.executable, d + "/web_svc.py"])); time.sleep(1)
    try:
        t = discovery.discover(); E = {(e["from"], e["to"], e["kind"]): e for e in t["edges"]}
        assert E[("web_svc.py", "db_svc.py", "traffic")]["ports"] == [16379]
        assert ("firewall", "web_svc.py", "exposed") in E or ("firewall", "web_svc.py", "allowed") in E or ("firewall", "web_svc.py", "unlisted") in E
        assert ("internet", "firewall", "inbound") in E and not any(k[1] == "db_svc.py" and k[0] == "firewall" for k in E)  # db is loopback-only
        os.environ["AUTOSIEM_INTERVAL"] = "1"
        with TestClient(app) as c:
            time.sleep(2)
            with open(log, "a") as f:
                for _ in range(12): f.write('1.2.3.4 - - [x] "GET /x HTTP/1.1" 500 12 "-" "curl"\n')
                for _ in range(6): f.write("Nov 26 sshd[9]: Failed password for root from 9.9.9.9 port 22 ssh2\n")
            time.sleep(1.5)
            with c.websocket_connect("/ws") as ws: snap = ws.receive_json()
            s = snap["analysis"]["services"]["web_svc.py"]
            print("SUMMARY", s); print("ALERTS", [(a["rule"], a["message"]) for a in snap["analysis"]["alerts"]]); print("JOURNAL", snap["analysis"]["journal"])
            assert s["http"]["5xx"] == 12 and s["total"] == 18, s          # 15 pre-existing lines NOT ingested
            assert s["ssh_failed"] == 6 and s["top_attackers"][0][0] == "9.9.9.9" and s["top_users"][0][0] == "root"
            assert {"ssh_bruteforce", "http_5xx_spike"} <= {a["rule"] for a in snap["analysis"]["alerts"]}
            assert "Failed password" not in str(snap["analysis"])          # raw lines never exposed
    finally:
        for p in procs: p.kill()
