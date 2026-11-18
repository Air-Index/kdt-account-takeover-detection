#!/bin/bash
cd /home/ubuntu/kdt-detect
pip3 install --user -r requirements.txt --break-system-packages -q 2>/dev/null
exec python3 network_detect.py
