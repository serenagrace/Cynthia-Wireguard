#!/bin/bash
set -e
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
cd -- "$(dirname -- "$0")/.."
exec /usr/bin/python3 -I cynthia_wireguard/setup.py "$@"
