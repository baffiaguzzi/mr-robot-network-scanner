#!/bin/bash

# ===============================
# Network Health Check - macOS
# ===============================

cd "$(dirname "$0")"

echo "=============================="
echo " Network Health Check - macOS "
echo "=============================="
echo ""

python3 network_check.py

echo ""
read -p "Press ENTER to exit..."