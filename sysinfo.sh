#!/bin/bash
# sysinfo.sh - a simple system information script

echo "=== System Information ==="

echo "Date:"
date

echo "Logged in as:"
whoami

location=$(pwd)
echo "Current directory: $location"

echo "=== End of report ==="
