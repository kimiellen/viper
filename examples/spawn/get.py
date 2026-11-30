#!/usr/bin/env python3
# spawn `viper-cli get <ref>` and write the secret byte-exact to stdout.
# Usage: python3 get.py <bookmark-id>/<record-name>
import os
import subprocess
import sys

if len(sys.argv) != 2:
    sys.stderr.write("usage: python3 get.py <bookmark-id>/<record-name>\n")
    sys.exit(2)

r = subprocess.run(
    ["viper-cli", "get", sys.argv[1]],
    env={**os.environ, "VIPER_CLIENT_NAME": "example-python"},
    capture_output=True,
)
if r.returncode != 0:
    sys.stderr.buffer.write(r.stderr)
    sys.exit(r.returncode)
sys.stdout.buffer.write(r.stdout)  # 密钥原文逐字节（多行保真，无尾换行）
