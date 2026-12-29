# Phase 2: Investigation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Collect public evidence about each suspected site, show it on the site's page, and send alerts to Discord, without the laptop ever contacting a suspected site.

**Architecture:** A new `investigator` container takes sites scoring 40 or more from PostgreSQL and looks each one up through approved services only. It has its own database role and its own outbound proxy, so the collector gains no new access. Results are stored one row per site and kind of evidence, which also serves as the work queue.

**Tech Stack:** As phase 1. No new Python packages and no new images.

**Spec:** `docs/superpowers/specs/2026-12-28-phish-campaign-tracker-design.md`

## Global Constraints

- Nothing on the laptop may contact a suspected site, including direct DNS. Only bare domain names are sent to outside services.
- Total storage 2 GB. Memory limits for all containers together stay under 1.5 GB (976 MB now, 1,264 MB after this phase).
- Zero cost. If a service asks for a payment card, that feature is dropped.
- Everything works without any key. Missing evidence is shown as unavailable, never as a clean result.
- Keys live only in `.env` and reach only the investigator. No key or webhook address may appear in a log, an error, a page, or the database.
- Personal registrant data is never stored.
- Suspicious addresses are displayed disabled and never linked. Wording is "suspected".
- Scores: 40 and above is investigated, 70 and above alerts.
- Automated tests never use the internet. Live checks are separate, named steps.
- No Claude attribution on commits or pull requests.

## What was checked on 2026-12-29

| Finding | Consequence |
|---|---|
| `.ph` gives an address to unregistered names. 48 of our 51 flagged `.ph` names match it and have no nameservers | Detect this first. Such sites are not alerted or submitted |
| `.ph`, `.me`, `.co`, `.ru`, `.eu` and `.io` are not in the official registration lookup list | Registration is "unavailable" for them |
| 11 registries tested, including `.com`, `.in`, `.dev`, `.ai`, `.xyz` and `.shop`, all returned a registration date and registrar | A fixed list of registries is enough, and keeps the proxy list short |
| urlscan search without a key allows 30 a minute, 100 an hour and 500 a day | Search needs no key. Submitting does |
| Safe Browsing version 5 has a simple lookup for up to 50 addresses, and requires replies to be cached for the time it states | Use version 5 |
| OpenPhish's free feed redirects to `raw.githubusercontent.com`. Its terms allow academic research but not sharing the data | Fetch from there, and never publish or commit the data |
| About 50 to 100 sites a day score 40 or more, and about 5 to 7 score 70 or more | Well inside every known limit |

## Review Focus

1. A failed request must not reveal the Discord webhook address or an API key in the log. (Task 2)
2. Sites on a shared platform, such as `name.workers.dev`: the platform's age and registrar must not be shown as the site's. (Task 4)
3. The laptop sleeps for hours, then wakes: no false "source has gone quiet" alert. (Task 6)
4. Turning on Discord for the first time with many saved sites: one summary, not a flood. (Task 6)
5. An existing phase 1 database gains the new tables without losing data, and running `start` twice is harmless. (Task 1)

## Files

| File | Responsibility |
|---|---|
| `db/03-investigation.sh` | New tables, columns and role; safe to run repeatedly |
| `src/tracker/fetch.py` (modify) | JSON requests, headers, secret-free errors |
| `src/tracker/casefile.py` | Investigator's storage: queue, evidence, alerts, blocklists |
| `src/tracker/dns.py` | DNS, wildcard check and network owner |
| `src/tracker/registration.py`, `config/registries.yaml` | Registration lookups |
| `src/tracker/urlscan.py` | Search, submit, collect |
| `src/tracker/alerts.py` | Discord messages |
| `src/tracker/blocklists.py` | Safe Browsing and OpenPhish timing |
| `src/tracker/investigator.py` | Main loop |
| `docker/proxy/investigator.conf` | Investigator's approved services |
| `web.py`, `db.py`, `templates/`, `compose.yaml`, `tracker.ps1`, `.env.example`, `ci.yml`, `README.md` (modify) | Pages, containers, commands |

---

### Task 1: Database changes and upgrade path

**Files:** Create `db/03-investigation.sh`; Modify `src/tracker/db.py`, `src/tracker/web.py`, `compose.yaml`, `compose.test.yaml`, `tracker.ps1`, `.env.example`, `.github/workflows/ci.yml`, `.github/dependabot.yml`, `tests/conftest.py`; Test `tests/test_upgrade.py`

**Interfaces:**
- Produces tables:
  - `evidence(site_id, kind, status, attempts, next_try_at, checked_at, data jsonb)`, primary key `(site_id, kind)`, deleted with its site. `kind`: `dns`, `registration`, `urlscan`. `status`: `pending`, `waiting`, `done`, `none`, `unavailable`, `failed`
  - `alerts(id, kind, site_id, subject, sent_at, skipped boolean)`, unique `(kind, site_id)`, `site_id` nullable for source alerts
  - `blocklist_checks(site_id, source, first_checked_at, last_checked_at, first_listed_at)`, primary key `(site_id, source)`
  - `blocklist_runs(id, source, ran_at, ok)`, `openphish_hosts(host primary key, first_seen_at, mentions_brand)`
  - `investigator_state(only_row, message, updated_at)`
- Produces columns on `sites`: `extra_points smallint default 0`, `extra_reasons jsonb default '[]'`, `standing text` (null or `unregistered`), and generated `total smallint` = `least(100, score + extra_points)`.
- Produces role `tracker_investigator`: reads everything; writes the tables above; on `sites` may update only `extra_points`, `extra_reasons` and `standing`.

- [ ] **Step 1:** Write failing tests: `test_upgrade_keeps_existing_sites` (build a database from `01` and `02` only, insert a site, run `03`, site unchanged with `total == score`), `test_upgrade_twice_is_harmless`, `test_investigator_cannot_change_score` (expects `InsufficientPrivilege`), `test_collector_can_still_delete_low_sites_with_evidence`.
- [ ] **Step 2:** Write `03-investigation.sh` using `IF NOT EXISTS`, creating the role only when absent and always setting its password from `INVESTIGATOR_DB_PASSWORD`.
- [ ] **Step 3:** `tracker.ps1 start` builds, starts `db` and waits, runs `docker compose exec -T db sh /docker-entrypoint-initdb.d/03-investigation.sh`, then starts the rest. CI does the same, and creates a throwaway `INVESTIGATOR_DB_PASSWORD`. `setup` adds missing lines to an existing `.env` and never changes lines already there.
- [ ] **Step 4:** Site list and page use `total`. The list hides `standing = 'unregistered'` unless "Include probably unregistered names" is ticked.
- [ ] **Step 5:** Dependabot ignores major updates of `postgres` and minor and major updates of `python`. PostgreSQL 19 cannot open data saved by version 17.
- [ ] **Step 6:** Run `pytest`. Back up the live database with `pg_dump` to a git-ignored file, run `./tracker.ps1 start`, and confirm the site, gap and position counts are unchanged. Commit `add investigation tables and upgrade step`.

### Task 2: Safe requests and the investigator's own proxy

**Files:** Modify `src/tracker/fetch.py`, `compose.yaml`, `docker/proxy/Dockerfile`, `tests/safety/check_isolation.sh`, `tests/safety/check_proxy_names.sh`; Create `docker/proxy/investigator.conf`, `config/registries.yaml`; Test `tests/test_fetch.py`, `tests/safety/test_approved_hosts.py`

**Interfaces:**
- Produces: `Reply(status: int, headers: httpx.Headers, body: bytes)` with `.json()`; `Fetcher.send(method: str, url: str, *, headers: dict | None = None, json: object | None = None, accept: frozenset[int] = {200}, attempts: int = 2) -> Reply`; `RateLimited(FetchFailed)` with `.wait: float`. Errors from `send` name the host only.
- Produces: `config/registries.yaml`, mapping each ending to its registry address.

- [ ] **Step 1:** Write failing tests:

```python
def test_errors_never_contain_the_secret_address(caplog):
    url = "https://discord.com/api/webhooks/1/SECRET"
    with pytest.raises(FetchFailed) as error:
        fetcher_returning(500).send("POST", url, json={})
    assert "discord.com" in str(error.value)
    assert "SECRET" not in str(error.value) + repr(error.value.__cause__) + caplog.text


def test_every_registry_is_approved_by_the_proxy():
    assert registry_hosts() <= approved_hosts("docker/proxy/investigator.conf")
```

  Also `test_rate_limit_reports_the_wait` (429 with `X-Rate-Limit-Reset-After: 46` gives `wait == 46`), `test_redirects_are_not_followed`, and `test_collector_proxy_is_unchanged` (its approved hosts are exactly the three from phase 1).
- [ ] **Step 2:** Implement. Raise `send` errors with `from None`, because the original error holds the full address.
- [ ] **Step 3:** Fill `registries.yaml` from IANA's list for: com, net, org, info, biz, in, dev, app, online, site, tech, store, shop, top, xyz, icu, cfd, sbs, club, live, ai, asia, vip, buzz, click, cloud, uk.
- [ ] **Step 4:** `investigator.conf` has the same rules as `squid.conf`, but approves `cloudflare-dns.com`, `urlscan.io`, `discord.com`, `safebrowsing.googleapis.com`, `raw.githubusercontent.com` and the registry hosts.
- [ ] **Step 5:** Add containers `investigator` (192 MB, same locks as the collector, networks `data` and `investigate_out`) and `investigator-proxy` (96 MB, networks `investigate_out` and `internet`). Keys are passed only to `investigator`.
- [ ] **Step 6:** Extend the isolation check to run in both containers: the investigator is refused `example.com`, bare addresses and the certificate logs; the collector is refused `urlscan.io` and `discord.com`, and cannot reach the investigator's proxy. Run it. Expected: all PASS. Commit `add separate way out for investigations`.

### Task 3: Queue, DNS and network owner

**Files:** Create `src/tracker/casefile.py`, `src/tracker/dns.py`, `src/tracker/investigator.py`; Test `tests/test_casefile.py`, `tests/test_dns.py`, `tests/test_investigator.py`

**Interfaces:**
- Produces: `CaseFile(url)` with `enqueue() -> int`, `next_job(now) -> Job | None`, `save(job, status, data, next_try_at=None)`, `retry(job, now, reason)`, `add_points(site_id, points, reason)`, `set_standing(site_id, standing)`; `Job(site_id: int, domain: str, total: int, kind: str, attempts: int, data: dict)`.
- Produces: `look_up(fetcher, name: DomainName) -> DnsResult(status: str, addresses: tuple[str, ...], cname: str | None, nameservers: tuple[str, ...], networks: tuple[Network, ...], wildcard: bool)`; `Network(asn: int, owner: str, prefix: str, country: str)`.

- [ ] **Step 1:** Write failing queue tests: highest total first, then newest; sites below 40 are never queued; a job retries after 5 minutes, 30 minutes, 2 hours and 12 hours, then becomes `failed`; jobs survive a restart; `urlscan` waits until `dns` and `registration` are settled.
- [ ] **Step 2:** Write failing DNS tests:

```python
def test_registry_wildcard_is_not_a_registered_site():
    # A made-up name under the same ending has the same address, and there are no nameservers.
    result = look_up(replies(site="192.0.2.9", made_up="192.0.2.9", ns=[]), name)
    assert result.wildcard


def test_same_address_with_own_nameservers_is_registered():
    result = look_up(replies(site="192.0.2.9", made_up="192.0.2.9", ns=["ns1.example.net"]), name)
    assert not result.wildcard
```

  Also: private or reserved addresses are recorded but not sent for an owner lookup; IPv6 uses `origin6.asn.cymru.com`; a server failure is retried and is not "no address"; a name with no address is `none` and is checked again after 6 and 24 hours; at most 20 addresses are stored.
- [ ] **Step 3:** Implement with Cloudflare's JSON service. Ask for A, AAAA and CNAME for the full name, and NS for the registered name. The made-up name is 16 random letters under the same ending, cached for a day per ending. Owners come from Team Cymru TXT records through the same service.
- [ ] **Step 4:** A wildcard result sets `standing = 'unregistered'` and is rechecked after 1 and 7 days, clearing the mark if the name has since been registered.
- [ ] **Step 5:** Implement the loop: one job at a time, 5 seconds between empty checks, database reconnects as in the collector, a clean stop within 20 seconds.
- [ ] **Step 6:** Run `pytest`. Commit `add investigation queue, DNS and network owner`.

### Task 4: Registration

**Files:** Create `src/tracker/registration.py`; Modify `config/scoring.yaml`, `src/tracker/investigator.py`; Test `tests/test_registration.py`

**Interfaces:**
- Produces: `look_up(fetcher, name: DomainName, registries: dict[str, str]) -> Registration(status: str, reason: str | None, registered_at: datetime | None, expires_at: datetime | None, registrar: str | None, nameservers: tuple[str, ...])`.

- [ ] **Step 1:** Write failing tests from recorded replies for well-known domains, with contact details replaced by made-up ones:
  - `test_personal_details_are_never_kept`: a reply holding a registrant name, email and phone; none appears in the saved data
  - `test_shared_platform_is_unavailable`: `name.workers.dev` makes no request and gives the reason "Hosted on a shared platform (workers.dev)"
  - `test_ending_without_a_service_is_unavailable`: `.ph`
  - `test_not_found_is_none`: status 404
  - `test_missing_dates_are_allowed`
- [ ] **Step 2:** Implement. Detect shared platforms by comparing the registered name with and without the private part of the suffix list.
- [ ] **Step 3:** Add `new_domain: 15` to the weights. A domain registered 30 days or less before its certificate was logged gains 15 points, with the reason "Registered N days before its certificate". Applying it twice must not add it twice.
- [ ] **Step 4:** Run `pytest`. Commit `add registration lookups`.

### Task 5: urlscan and the evidence page

**Files:** Create `src/tracker/urlscan.py`; Modify `src/tracker/investigator.py`, `src/tracker/db.py`, `src/tracker/web.py`, `src/tracker/templates/site.html`, `src/tracker/templates/health.html`; Test `tests/test_urlscan.py`, `tests/test_web.py`

**Interfaces:**
- Produces: `search(fetcher, domain, key) -> Scan | None`, `submit(fetcher, domain, key) -> str` (the scan's ID), `collect(fetcher, scan_id, key) -> Scan | None`; `Scan(scan_id, scanned_at, title, final_domain, address, server, owner, http_status, malicious: bool | None)`.
- Produces: `Store.evidence(site_id) -> dict[str, dict]`.

- [ ] **Step 1:** Write failing tests: an existing scan from the last 30 days is reused and nothing is submitted; a submission happens only when total is 70 or more, a key is set, and `standing` is null; the submitted body is exactly `{"url": "https://<domain>", "visibility": "public"}`; a scan is collected after 15 seconds, then every 30 seconds for up to 10 minutes; a used-up quota waits for the stated reset; a refused submission becomes `unavailable` with urlscan's reason; missing fields do not fail; no key gives `unavailable` when no scan exists.
- [ ] **Step 2:** Implement. If the full result is over the 5 MB limit, keep the summary from search instead.
- [ ] **Step 3:** Show evidence on the site page in four parts: address and network, registration, page, and extra score reasons. Each part says when it was checked, or why it is missing. The scan links to `https://urlscan.io/result/<id>/` only when the ID is a valid UUID. A note says that urlscan holds the page picture, so nothing from the suspected site loads locally.
- [ ] **Step 4:** Write `test_harmful_page_title_is_escaped` using `<script>alert(1)</script>`, and `test_unregistered_site_is_labelled`.
- [ ] **Step 5:** Health page shows waiting and failed lookups, the time of the investigator's last activity, and which services have keys, as yes or no.
- [ ] **Step 6:** Run `pytest`. Commit `add page evidence and evidence page`.

### Task 6: Discord alerts

**Files:** Create `src/tracker/alerts.py`; Modify `src/tracker/investigator.py`, `src/tracker/casefile.py`; Test `tests/test_alerts.py`

**Interfaces:**
- Produces: `Alerter(casefile, fetcher, webhook_url: str | None, clock, monotonic)` with `tick() -> None`; `site_message(site, evidence) -> dict`.

- [ ] **Step 1:** Write failing tests:

```python
def test_message_cannot_ping_or_link():
    body = site_message(site(domain="sbi-kyc.example"), {})
    assert body["allowed_mentions"] == {"parse": []}
    assert "sbi-kyc[.]example" in body["content"]
    assert "sbi-kyc.example" not in body["content"]
    assert "suspected" in body["content"].lower()
```

  Also:
  - one alert per site, even after a restart
  - an alert waits until evidence is settled, or 30 minutes after detection
  - none for `standing = 'unregistered'`
  - at least 30 seconds apart and at most 10 an hour; the rest stay queued
  - the first run marks sites older than 24 hours as skipped and sends one summary
  - a rate limit waits as told; a deleted webhook (404) stops sending and shows on the health page
  - no webhook means no requests
  - a webhook address not starting with `https://discord.com/api/webhooks/` is refused, without printing it
- [ ] **Step 2:** Write failing source tests: "gone quiet" needs two checks 5 minutes of running time apart, using `health.assess`; one message when a source goes quiet and one when it recovers; none after a normal stop; none when the clock jumps 8 hours between checks.
- [ ] **Step 3:** Implement. Send with `?wait=true` and record the alert only after Discord confirms it. A crash in between can repeat one alert, which is better than losing it.
- [ ] **Step 4:** Run `pytest`. Commit `add Discord alerts`.

### Task 7: Blocklist timing

Not in the short phase title, but the design starts it in phase 2 so that data builds up for the results.

**Files:** Create `src/tracker/blocklists.py`; Modify `src/tracker/investigator.py`; Test `tests/test_blocklists.py`

**Interfaces:**
- Produces: `check_safe_browsing(fetcher, key, domains: Sequence[str]) -> tuple[set[str], timedelta]` (listed domains, how long the reply may be reused); `read_openphish(body: bytes, brands) -> list[tuple[str, bool]]` (host, mentions a brand).

- [ ] **Step 1:** Write failing tests: at most 50 addresses per request; the key goes in the `X-Goog-Api-Key` header, never the address; nothing is asked again before the stated time; the first listing time is never overwritten; a failed run is recorded and changes no site; OpenPhish keeps host names only and skips bad lines; missing keys give no requests.
- [ ] **Step 2:** Implement. Check registered sites scoring 40 or more, hourly at most, for 30 days after detection. Read OpenPhish every 6 hours.
- [ ] **Step 3:** The site page shows "Listed by Google Safe Browsing since …" or "Not listed when last checked …", with Google's required wording that protection is not perfect, and its attribution link.
- [ ] **Step 4:** Run `pytest`. Commit `start blocklist timing`.

### Task 8: Prove it on live data

**Files:** Modify `README.md`; Create `docs/phase-2-results.md`

- [ ] **Step 1 (student):** Create a free urlscan.io account and key, a Discord server with a webhook, and a Google Safe Browsing key. Put them in `.env` by hand. Never paste them into a chat, a commit or a screenshot. Any of the three can be skipped.
- [ ] **Step 2:** Run without keys first. Confirm DNS, registration and urlscan search work, and that the rest says "unavailable".
- [ ] **Step 3:** With keys, confirm Google's published test address is reported as listed and a test alert reaches Discord. Show the student the first alert and the first site to be submitted, and wait for a yes before turning on automatic sending.
- [ ] **Step 4:** Run for 24 hours with one stop. Confirm no job is lost and nothing is alerted twice.
- [ ] **Step 5:** Search the logs of every container and the database for each key. Expected: no match.
- [ ] **Step 6:** Hand-check 10 evidence pages against the services. Record how many sites had each kind of evidence, the number that are probably unregistered, lookup times, peak memory and total storage.
- [ ] **Step 7:** Run an independent review of the whole branch and fix important findings test-first. Update the README and commit `document phase 2 results`.

**Phase 2 is done when:** a real, registered site scoring 70 or more has a complete evidence page (address, network, registration and page), its alert arrived in Discord, both isolation checks pass, storage is within 2 GB, and CI is green.
