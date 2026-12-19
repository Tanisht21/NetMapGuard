#!/usr/bin/env python3
"""AutoSIEM agent. Run it on a VM to report that VM's REAL listening services (including loopback-only and firewalled ones)
and its outbound connections to the AutoSIEM collector. Standard library only: Linux uses `ss`; other systems need `pip install psutil`.
Run as root/Administrator to see every process.

    python3 agent.py --server http://COLLECTOR_IP:8089 --token TOKEN [--interval 5] [--once]
"""
import argparse, json, os, platform, re, socket, subprocess, sys, time, urllib.error, urllib.request

PROC = re.compile(r'\("([^"]*)",pid=(\d+)')
LISTEN = re.compile(r'^(?:LISTEN\s+)?\d+\s+\d+\s+(\S+):(\d+)\s+\S+\s*(.*)$')
ESTAB = re.compile(r'^(?:ESTAB\s+)?\d+\s+\d+\s+(\S+):(\d+)\s+(\S+):(\d+)\s*(.*)$')
INTERP = ("python", "node", "java", "ruby", "php", "perl")

def _addr(a): return a.strip("[]").split("%")[0].replace("*", "0.0.0.0")

def _args(pid):
    try: return [x.decode("utf-8", "replace") for x in open(f"/proc/{pid}/cmdline", "rb").read().split(b"\0") if x][1:]
    except OSError: return []

def label_of(name, args):
    """`python3 -m http.server 9000` -> http.server ; `node app.js` -> app.js ; otherwise the process name."""
    if name.startswith(INTERP):
        if "-m" in args and args.index("-m") + 1 < len(args): return args[args.index("-m") + 1]
        plain = [a for a in args if not a.startswith("-")]
        if plain: return os.path.basename(plain[0])
    return name

def _proc(rest, args_of):
    m = PROC.search(rest)
    if not m: return None, "", ""
    pid = int(m.group(2)); return pid, m.group(1), label_of(m.group(1), args_of(pid))

def parse_ss(listen_txt, est_txt, args_of=_args):
    """Parse `ss -tlnp` and `ss -tnp state established` output into plain dicts."""
    listen, est = [], []
    for l in listen_txt.splitlines():
        m = LISTEN.match(l.strip())
        if not m: continue
        pid, name, label = _proc(m.group(3), args_of)
        listen.append({"port": int(m.group(2)), "bind": _addr(m.group(1)), "pid": pid, "process": name, "label": label})
    for l in est_txt.splitlines():
        m = ESTAB.match(l.strip())
        if not m: continue
        pid, _, _ = _proc(m.group(5), args_of)
        est.append({"lport": int(m.group(2)), "rip": _addr(m.group(3)), "rport": int(m.group(4)), "pid": pid})
    return listen, est

def collect_psutil():
    import psutil
    listen, est, names = [], [], {}
    def nm(pid):
        if pid and pid not in names:
            try: p = psutil.Process(pid); names[pid] = (p.name(), label_of(p.name(), p.cmdline()[1:]))
            except Exception: names[pid] = ("", "")
        return names.get(pid, ("", ""))
    for c in psutil.net_connections(kind="tcp"):
        if c.status == psutil.CONN_LISTEN and c.laddr:
            n, lab = nm(c.pid); listen.append({"port": c.laddr.port, "bind": _addr(c.laddr.ip), "pid": c.pid, "process": n, "label": lab})
        elif c.status == psutil.CONN_ESTABLISHED and c.laddr and c.raddr:
            est.append({"lport": c.laddr.port, "rip": _addr(c.raddr.ip), "rport": c.raddr.port, "pid": c.pid})
    return listen, est

def collect():
    try:
        run = lambda *a: subprocess.run(a, capture_output=True, text=True, timeout=10).stdout
        out = run("ss", "-tlnp")
        if out.strip(): return parse_ss(out, run("ss", "-tnp", "state", "established"))
    except (OSError, subprocess.SubprocessError): pass
    return collect_psutil()

def my_ips():
    ips = set()
    try: ips |= set(re.findall(r"inet (\d+\.\d+\.\d+\.\d+)/", subprocess.run(["ip", "-4", "-o", "addr", "show"], capture_output=True, text=True, timeout=5).stdout))
    except (OSError, subprocess.SubprocessError): pass
    if not ips:
        try: ips |= set(socket.gethostbyname_ex(socket.gethostname())[2])
        except OSError: pass
    return sorted(i for i in ips if not i.startswith("127."))

def report():
    listen, est = collect()
    return {"version": 1, "hostname": socket.gethostname(), "os": platform.platform(), "ips": my_ips(), "listen": listen[:1000], "est": est[:2000]}

def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--server", required=True, help="collector agent URL, e.g. http://192.168.174.132:8089")
    ap.add_argument("--token", default=os.environ.get("AUTOSIEM_TOKEN", ""), help="shared secret shown by the collector")
    ap.add_argument("--interval", type=int, default=5); ap.add_argument("--once", action="store_true", help="print the report and exit")
    a = ap.parse_args()
    if os.name != "nt" and os.geteuid() != 0: print("NOTE: not root - process names of other users' services may be missing.", file=sys.stderr)
    last = None
    while True:
        rep = report()
        if a.once: print(json.dumps(rep, indent=1)); return
        try:
            req = urllib.request.Request(a.server.rstrip("/") + "/api/agent/report", json.dumps(rep).encode(), {"Content-Type": "application/json", "X-Token": a.token})
            urllib.request.urlopen(req, timeout=8).read(); msg = f"sending {len(rep['listen'])} services / {len(rep['est'])} connections"
        except urllib.error.HTTPError as e: msg = f"collector refused the report: HTTP {e.code} ({'wrong token' if e.code == 401 else 'error'})"
        except Exception as e: msg = f"cannot reach collector: {e}"
        if msg != last: print(time.strftime("%H:%M:%S"), msg, flush=True); last = msg
        time.sleep(a.interval)

if __name__ == "__main__":
    main()
