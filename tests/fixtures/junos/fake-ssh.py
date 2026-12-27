#!/usr/bin/python3
"""Stand-in for ssh in tests: joins its input and output to a test's socket.

The test plays the router. The socket lies next to the known-hosts file, and its
first line tells the test which process this is and how it was started.
"""

import json
import os
import select
import socket
import sys

option = "-oUserKnownHostsFile="
known_hosts = next(arg for arg in sys.argv if arg.startswith(option))
folder = os.path.dirname(known_hosts.removeprefix(option))
# ssh gives up on a password prompt only when it may not ask.
if os.path.exists(folder + "/password") and "-oBatchMode=yes" in sys.argv:
    sys.exit(255)
router = socket.socket(socket.AF_UNIX)
router.connect(folder + "/router")
start = {"pid": os.getpid(), "args": sys.argv[1:]}
router.sendall(json.dumps(start).encode() + b"\n")
while True:
    ready, _, _ = select.select([0, router], [], [])
    if router in ready:
        data = router.recv(65536)
        if not data:
            break
        while data:
            data = data[os.write(1, data) :]
    if 0 in ready:
        data = os.read(0, 65536)
        if not data:
            break
        router.sendall(data)
