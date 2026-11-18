#!/bin/bash
cd /home/ubuntu/kdt-detect
pip3 install --user -r requirements.txt --break-system-packages -q
exec python3 detect.py
