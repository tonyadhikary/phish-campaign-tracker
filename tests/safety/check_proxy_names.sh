#!/bin/sh
# An address must be refused even when its reverse name claims to be an approved service.
set -u
export MSYS_NO_PATHCONV=1 # keeps Git Bash on Windows from changing paths
image=${1:-phish-tracker-proxy:local}
network="proxy-check-$$"
docker network create --internal "$network" >/dev/null
id=$(docker run -d --rm --read-only --tmpfs /tmp --cap-drop ALL --network "$network" \
  --add-host www.gstatic.com:203.0.113.5 "$image")
docker run --rm -i --cap-drop ALL --network "container:$id" phish-tracker-app:local python - <<'PY'
import socket
import sys
import time


def ask(host):
    with socket.create_connection(("127.0.0.1", 3128), timeout=30) as proxy:
        proxy.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode())
        try:
            return proxy.recv(200).split(b"\r\n")[0].decode()
        except TimeoutError:
            return "no answer"


for _ in range(20):
    try:
        socket.create_connection(("127.0.0.1", 3128), timeout=2).close()
        break
    except OSError:
        time.sleep(1)

approved, address = ask("www.gstatic.com"), ask("203.0.113.5")
print("approved name:", approved)
print("bare address: ", address)
# With no way out, an approved request passes the rules and then fails to connect (503).
passed = " 503 " in approved and " 403 " in address
print("PASS" if passed else "FAIL", "only the approved name gets past the rules")
sys.exit(not passed)
PY
result=$?
docker logs "$id" 2>&1 | tail -4
docker stop "$id" >/dev/null
docker network rm "$network" >/dev/null
exit $result
