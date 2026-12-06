#!/usr/bin/env bash
# Quick start without installing a service:  bash run.sh   then open http://127.0.0.1:8088
cd "$(dirname "$0")"
[ -d venv ] || python3 -m venv venv
./venv/bin/pip install -q -r requirements.txt
exec sudo ./venv/bin/python -m autosiem
