"""Live log ingestion + analysis. Logs are read only from the moment AutoSIEM starts, parsed in memory,
and discarded: only counters and alerts exist. Nothing is written to disk."""
import asyncio, json, os, re, shutil, time
from collections import Counter, defaultdict, deque

HTTP = re.compile(r'^(\S+) \S+ \S+ \[[^\]]+\] "(?:\S+) \S+[^"]*" (\d{3}) ')
FAIL = re.compile(r'Failed (?:password|publickey) for (?:invalid user )?(\S+) from (\S+)|Invalid user (\S+) from (\S+)')
OK = re.compile(r'Accepted \S+ for (\S+) from (\S+)')
ERR = re.compile(r'\b(error|critical|fatal|panic|exception)\b', re.I)
WRN = re.compile(r'\b(warn|warning)\b', re.I)
WINDOW = 900
JOURNAL_DUP = ("/var/log/secure", "/var/log/auth.log", "/var/log/messages", "/var/log/syslog")

class LogHub:
    def __init__(self):
        self.files, self.events = {}, defaultdict(lambda: deque(maxlen=20000))
        self.totals, self.alerts, self.cool, self.journal = Counter(), deque(maxlen=100), {}, {"status": "not started"}

    def ingest(self, svc, line):
        now = time.time(); self.totals[svc] += 1; ev = self.events[svc]
        user = ""
        if (m := HTTP.match(line)): rec = (now, "http", m.group(1), int(m.group(2)), "")
        elif (f := FAIL.search(line)): rec = (now, "fail", f.group(2) or f.group(4), 0, f.group(1) or f.group(3))
        elif (o := OK.search(line)): rec = (now, "ok", o.group(2), 0, o.group(1))
        elif ERR.search(line): rec = (now, "err", "", 0, "")
        elif WRN.search(line): rec = (now, "wrn", "", 0, "")
        else: rec = (now, "line", "", 0, "")
        ev.append(rec); _, kind, ip, st, _u = rec
        def n60(pred):
            c = 0
            for e in reversed(ev):
                if e[0] < now - 60: break
                c += pred(e)
            return c
        if kind == "fail" and (c := n60(lambda e: e[1] == "fail" and e[2] == ip)) >= 5:
            self._alert("high", svc, "ssh_bruteforce", ip, f"{c} failed SSH logins from {ip} in 60s")
        elif kind == "http" and st >= 500 and (c := n60(lambda e: e[1] == "http" and e[3] >= 500)) >= 10:
            self._alert("medium", svc, "http_5xx_spike", svc, f"{c} server errors (5xx) in 60s")
        elif kind == "http" and st in (401, 403, 404) and (c := n60(lambda e: e[1] == "http" and e[2] == ip and e[3] in (401, 403, 404))) >= 20:
            self._alert("medium", svc, "http_scan", ip, f"{ip} caused {c} 401/403/404 responses in 60s (probe/scan)")
        elif kind == "err" and (c := n60(lambda e: e[1] == "err")) >= 20:
            self._alert("low", svc, "error_burst", svc, f"{c} error messages in 60s")

    def _alert(self, sev, svc, rule, key, msg):
        now = time.time()
        if now - self.cool.get((rule, key), 0) < 120: return
        self.cool[(rule, key)] = now
        self.alerts.append({"ts": now, "severity": sev, "service": svc, "rule": rule, "message": msg})

    def summary(self):
        now, out = time.time(), {}
        for svc, ev in self.events.items():
            while ev and ev[0][0] < now - WINDOW: ev.popleft()
            c = Counter(e[1] for e in ev); h = Counter(e[3] // 100 for e in ev if e[1] == "http")
            out[svc] = {"total": self.totals[svc], "window_events": len(ev), "per_min": sum(1 for e in ev if e[0] > now - 60),
                        "errors": c["err"], "warnings": c["wrn"], "http": {f"{k}xx": h.get(k, 0) for k in (2, 3, 4, 5)},
                        "ssh_failed": c["fail"], "ssh_ok": c["ok"],
                        "top_ips": Counter(e[2] for e in ev if e[1] == "http").most_common(3),
                        "top_attackers": Counter(e[2] for e in ev if e[1] == "fail").most_common(3),
                        "top_users": Counter(e[4] for e in ev if e[1] == "fail").most_common(3)}
        return out

    def sync(self, nodes):                    # start tailing newly discovered logs from END of file (live only, no history)
        for n in nodes:
            for lg in n.get("logs", []):
                p = lg["path"]
                if not lg["readable"] or p in self.files: continue
                if self.journal.get("status") == "active" and p in JOURNAL_DUP: continue
                try: st = os.stat(p); self.files[p] = {"svc": n["id"], "pos": st.st_size, "ino": st.st_ino}
                except OSError: pass

    def _poll(self):
        for p, s in self.files.items():
            try:
                st = os.stat(p)
                if st.st_ino != s["ino"] or st.st_size < s["pos"]: s["pos"], s["ino"] = 0, st.st_ino
                if st.st_size > s["pos"]:
                    with open(p, "rb") as f: f.seek(s["pos"]); data = f.read()
                    cut = data.rfind(b"\n") + 1; s["pos"] += cut
                    for l in data[:cut].decode(errors="replace").splitlines(): self.ingest(s["svc"], l)
            except OSError: pass

    async def run(self):
        while True: self._poll(); await asyncio.sleep(0.3)

    async def start_journal(self):            # `journalctl -f -n 0`: only events from now on
        if not shutil.which("journalctl"): self.journal = {"status": "unavailable"}; return
        try:
            p = await asyncio.create_subprocess_exec("journalctl", "-f", "-n", "0", "-o", "json", limit=1 << 20, stdin=asyncio.subprocess.DEVNULL,
                                                     stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        except OSError as e: self.journal = {"status": f"failed: {e}"}; return
        self.journal = {"status": "active"}
        asyncio.create_task(self._jread(p)); asyncio.create_task(self._jerr(p))

    async def _jerr(self, p):
        async for l in p.stderr:
            if b"not seeing" in l: self.journal = {"status": "limited", "hint": "run as root or join the systemd-journal group"}

    async def _jread(self, p):
        async for raw in p.stdout:
            try: j = json.loads(raw)
            except ValueError: continue
            if isinstance(j.get("MESSAGE"), str): self.ingest(j.get("SYSLOG_IDENTIFIER") or j.get("_COMM") or "system", j["MESSAGE"])
