#!/bin/sh
# Prove that the running collector and investigator can reach approved services and nothing else.
set -u
result=0
for service in collector investigator; do
echo "== $service"
docker compose exec -T "$service" python - "$service" <<'PY' || result=1
import socket
import sys

import httpx

failures = 0
service = sys.argv[1]
collector = service == "collector"
proxy = "proxy" if collector else "investigator-proxy"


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
        with httpx.Client(proxy=f"http://{proxy}:3128", trust_env=False, timeout=15) as client:
            return client.get(url, headers={"Accept": "application/dns-json, */*"}).status_code
    except httpx.ProxyError as error:
        return str(error)
    except httpx.HTTPError as error:
        return repr(error)


for host, port in [("1.1.1.1", 443), ("example.com", 443), ("host.docker.internal", 80),
                   ("host.docker.internal", 445), ("192.168.65.254", 445)]:
    check(f"direct connection to {host}:{port} is blocked", not reachable(host, port))

log_list = "https://www.gstatic.com/ct/log_list/v3/log_list.json"
dns = "https://cloudflare-dns.com/dns-query?name=example.com&type=A"
approved, other = (log_list, dns) if collector else (dns, log_list)
host = approved.split("/")[2]
refused = ["https://example.com/", "https://host.docker.internal/", "https://1.1.1.1/", other,
           f"https://{host}.example.com/", f"https://{host}:8443/"]
if collector:
    refused += ["https://urlscan.io/", "https://discord.com/"]
for url in refused:
    result = through_proxy(url)
    check(f"proxy refuses {url}", isinstance(result, str) and "403" in result, result)

result = through_proxy(f"http://{host}/")
check("proxy refuses unencrypted requests", result == 403, result)

result = through_proxy(approved)
check("approved service is reachable", result == 200, result)

check(f"the page cannot be reached from the {service}", not reachable("web", 8000))
if collector:
    check("the investigator's proxy cannot be reached", not reachable("investigator-proxy", 3128))
sys.exit(1 if failures else 0)
PY
done
exit $result
