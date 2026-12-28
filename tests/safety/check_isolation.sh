#!/bin/sh
# Prove that the running collector can reach approved services and nothing else.
set -u
docker compose exec -T collector python - <<'PY'
import socket
import sys

import httpx

failures = 0


def check(label, passed, detail=""):
    global failures
    failures += not passed
    print("PASS" if passed else "FAIL", label, detail)


def reachable(host, port):
    try:
        socket.create_connection((host, port), timeout=4).close()
        return True
    except OSError:
        return False


def through_proxy(url):
    try:
        with httpx.Client(proxy="http://proxy:3128", trust_env=False, timeout=15) as client:
            return client.get(url).status_code
    except httpx.ProxyError as error:
        return str(error)
    except httpx.HTTPError as error:
        return repr(error)


for host, port in [("1.1.1.1", 443), ("example.com", 443), ("host.docker.internal", 80),
                   ("host.docker.internal", 445), ("192.168.65.254", 445)]:
    check(f"direct connection to {host}:{port} is blocked", not reachable(host, port))

for url in ["https://example.com/", "https://host.docker.internal/", "https://1.1.1.1/",
            "https://www.gstatic.com.example.com/", "https://www.gstatic.com:8443/"]:
    result = through_proxy(url)
    check(f"proxy refuses {url}", isinstance(result, str) and "403" in result, result)

result = through_proxy("http://www.gstatic.com/")
check("proxy refuses unencrypted requests", result == 403, result)

result = through_proxy("https://www.gstatic.com/ct/log_list/v3/log_list.json")
check("approved service is reachable", result == 200, result)

check("the page cannot be reached from the collector", not reachable("web", 8000))
sys.exit(1 if failures else 0)
PY
