import os, uvicorn
if os.geteuid() != 0: print("NOTE: not running as root - root-only logs (/var/log/secure, httpd...) and other users' processes may be invisible.")
uvicorn.run("autosiem.app:app", host=os.environ.get("AUTOSIEM_HOST", "127.0.0.1"), port=int(os.environ.get("AUTOSIEM_PORT", "8088")), log_level="warning")
