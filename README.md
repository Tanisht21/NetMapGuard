# AutoSIEM
1. **Flowchart from live sockets**: listening ports/IPs + established connections -> internet -> firewall -> web -> app -> db (and remote hosts).
   Roles come from process name and port (3306/5432/6379 = db, 80/443/8080 = web). firewalld rules are read from /etc/firewalld XML (ports not allowed are shown red).
2. **Real-time analysis, not lines**: per-service rate, errors, HTTP 2xx-5xx, SSH failed/ok, top IPs/attackers/users, plus alerts (SSH brute force, 5xx spike, probe/scan, error burst).
3. **Live only, nothing saved**: logs are tailed from the moment the app starts (files from EOF, `journalctl -f -n 0`), parsed in memory and discarded. Only counters/alerts exist, nothing is written to disk.

Run: `bash run.sh` (uses sudo) or `sudo bash install.sh` (service). Open http://127.0.0.1:8088. Needs Python 3.9+.
Test: `pip install pytest && python -m pytest tests -q -s`
Limits: local host only; firewall rules parsed for firewalld default zone only (ufw/nftables rules not parsed); counters reset on restart.
