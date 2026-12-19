# AutoSIEM
0. **Network map (new, default tab)**: finds the other hosts/VMs on your network and draws one lane per machine: name + ID (MAC, else IP), a VM/container badge,
   and every open port with the service running on it. Columns run **Web → App → Database → Other**, so a database always sits after the web server that uses it.
   - *Finding hosts*: TCP probes (a refused connection also proves a host is up) + ping + the ARP cache, over every private IPv4 subnet this machine is on (clamped to /24 if larger). Or type subnets in the box.
   - *Name / ID*: this host's hostname, else reverse DNS, else NetBIOS, else the TLS certificate CN, else the IP. ID = MAC when visible (same L2 segment). VM badge from the MAC vendor (VMware, VirtualBox, KVM/QEMU, Hyper-V, Xen, Proxmox) and, for this host, DMI data.
   - *Services*: ~65 common ports are probed; each open port is identified from its banner / HTTP `Server` header / protocol reply (SSH, MySQL/MariaDB, PostgreSQL, Redis, MongoDB, nginx, Apache, Tomcat, gunicorn ...). nginx on 80+443 collapses into one box.
   - *Web → DB logic*: `observed` (solid green) = a real connection seen on this machine (e.g. nginx → mysql, even over loopback). `inferred` (dashed grey) = tier rule web → app → db, preferring a database on the **same VM** first, then the nearest ones; web → db directly if there is no app tier. Hover a link for the reason. Remote VMs' internal connections cannot be seen from outside, so those links are inferences, not facts.
   - API: `GET /api/network`, `POST /api/network/scan {"subnets":"192.168.1.0/24"}`. Env: `AUTOSIEM_SCAN_INTERVAL` (s, default 300, 0 = manual only), `AUTOSIEM_MAX_HOSTS` (1024), `AUTOSIEM_SCAN_CONCURRENCY` (200). Public ranges are refused unless `AUTOSIEM_ALLOW_PUBLIC=1`. **Only scan networks you own or are authorised to test.**
   - Limits: IPv4 only; hosts that drop every probe and are on another subnet (no ARP) are invisible; MAC/VM badge only works on the local segment; services on ports outside the probed list are not seen.

   - **Internal services (agent)**: a scan from outside cannot see ports blocked by a VM's firewall or bound to 127.0.0.1. Run the tiny agent on each VM (Python 3, standard library only; uses `ss` on Linux, `psutil` elsewhere):
     `curl -s http://COLLECTOR_IP:8089/agent.py -o agent.py && sudo python3 agent.py --server http://COLLECTOR_IP:8089 --token TOKEN`
     (the exact command, with the token, is in the *"install the agent"* box on the Network map tab; the token is also printed at startup, or set `AUTOSIEM_TOKEN`).
     It reports every listening socket and outbound connection every 5 s. Services only visible from inside are drawn with a dashed box: amber `[fw]` = listening but firewalled, grey `[int]` = loopback-only. Its connections also turn guessed links into `observed` ones (nginx -> php-fpm -> mysql, across VMs). An agent silent for 60 s is shown as `agent offline`.
     The collector listens for agents on port `AUTOSIEM_AGENT_PORT` (default 8089, all interfaces, token required); the dashboard stays on 127.0.0.1. **Open 8089/tcp on the collector's firewall** (`sudo firewall-cmd --add-port=8089/tcp --permanent && sudo firewall-cmd --reload`). Agent traffic is plain HTTP: use it on a lab/trusted network.

## This host (original features)
1. **Flowchart from live sockets**: listening ports/IPs + established connections -> internet -> firewall -> web -> app -> db (and remote hosts).
   Roles come from process name and port (3306/5432/6379 = db, 80/443/8080 = web). firewalld rules are read from /etc/firewalld XML (ports not allowed are shown red).
2. **Real-time analysis, not lines**: per-service rate, errors, HTTP 2xx-5xx, SSH failed/ok, top IPs/attackers/users, plus alerts (SSH brute force, 5xx spike, probe/scan, error burst).
3. **Live only, nothing saved**: logs are tailed from the moment the app starts (files from EOF, `journalctl -f -n 0`), parsed in memory and discarded. Only counters/alerts exist, nothing is written to disk.

Run: `bash run.sh` (uses sudo) or `sudo bash install.sh` (service). Open http://127.0.0.1:8088. Needs Python 3.9+.
Test: `pip install pytest && python -m pytest tests -q -s`
Limits: local host only; firewall rules parsed for firewalld default zone only (ufw/nftables rules not parsed); counters reset on restart.
