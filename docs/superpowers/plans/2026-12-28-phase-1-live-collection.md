# Phase 1: Live Collection Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Collect real certificate names, score them for imitation of Indian brands, store the suspicious ones, and show them on a local page, safely and within 2 GB.

**Architecture:** A Python collector reads names-only files from two certificate logs through an allow-list proxy, scores each name, and saves hits and its position in one PostgreSQL transaction. A read-only FastAPI page shows sites and health through a front-door container bound to `127.0.0.1`.

**Tech Stack:** Python 3.13, httpx, rapidfuzz, tldextract, psycopg 3, FastAPI, Jinja2, PostgreSQL 17 Alpine, Squid, nginx, Docker Compose, GitHub Actions.

**Spec:** `docs/superpowers/specs/2026-12-28-phish-campaign-tracker-design.md`

## Global Constraints

- New public repository `tonyadhikary/phish-campaign-tracker`. `osint_tdf` is not touched. No Claude attribution on commits or pull requests.
- Nothing may contact a suspected site. Phase 1 outbound hosts: `www.gstatic.com`, `mon.sycamore.ct.letsencrypt.org`, `.mon.ct.ipng.ch`, port 443 only.
- Total for images, database and logs: 2 GB. Database: warn at 400 MB, pause at 500 MB. Logs: 10 MB per container.
- All default containers together: at most 1.5 GB of memory.
- At most 4 connections per log family. Catch up at most 24 hours; record every gap.
- Scores: 40 and above is "investigate", 70 and above is "alert". Below 40 is deleted after 7 days.
- The only published port is `127.0.0.1:8080`. Containers never start by themselves (`restart: "no"`).
- Suspicious addresses are displayed disabled (`hxxps://example[.]com`) and never linked. Wording is "suspected".
- Automated tests never use the internet. Live checks are separate, named steps.

## Review Focus

1. Certificate names holding HTML, NUL bytes, or invalid labels: dropped and counted, without stopping the batch. (Task 2)
2. One permanently corrupt tile: recorded as a gap after 5 attempts, and collection continues. Network errors never cause a skip. (Task 6)
3. The laptop sleeps mid-batch and connections die: the collector reconnects and resumes with no loss. (Task 6)
4. Two collectors started together: the second exits with a clear message. (Task 5)
5. A log serves an older, smaller checkpoint: the saved position never moves backwards. (Task 6)

## Files

| File | Responsibility |
|---|---|
| `src/tracker/config.py`, `config/brands.yaml`, `config/scoring.yaml` | Settings, brands, weights |
| `src/tracker/domains.py` | Clean names, split them, disable them for display |
| `src/tracker/scorer.py` | Score and reasons |
| `src/tracker/ctlog.py` | Log list, checkpoint, tile paths, tile parsing |
| `src/tracker/fetch.py` | Outbound requests, size limits, backoff |
| `src/tracker/db.py`, `db/01-schema.sql`, `db/02-roles.sh` | Storage |
| `src/tracker/collector.py` | Collection loop and maintenance |
| `src/tracker/health.py`, `src/tracker/web.py`, `src/tracker/templates/`, `src/tracker/static/` | Local page |
| `Dockerfile`, `docker/proxy/`, `docker/frontdoor/`, `compose.yaml`, `compose.test.yaml` | Containers |
| `tracker.ps1` | setup, start, stop, status, clean |
| `.github/workflows/ci.yml`, `.github/dependabot.yml` | Automated checks |

---

### Task 1: Repository, settings and first automated check

**Files:** Create `.gitignore`, `.gitattributes`, `.env.example`, `.pre-commit-config.yaml`, `README.md`, `pyproject.toml`, `requirements.in`, `requirements.txt`, `requirements-dev.in`, `requirements-dev.txt`, `src/tracker/__init__.py`, `src/tracker/config.py`, `config/brands.yaml`, `config/scoring.yaml`, `.github/workflows/ci.yml`, `.github/dependabot.yml`; Test `tests/test_config.py`

**Interfaces:**
- Produces: frozen dataclasses `Brand(name: str, aliases: tuple[str, ...], official: tuple[str, ...], generic_aliases: frozenset[str])`, `Scoring(weights: dict[str, int], phishing_words: frozenset[str], risky_suffixes: frozenset[str], safe_suffixes: tuple[str, ...], investigate_at: int, alert_at: int)`, `Settings(database_url: str, proxy_url: str | None, log_families: tuple[str, ...], db_warn_bytes: int, db_pause_bytes: int)`; functions `load_brands(path: Path) -> tuple[Brand, ...]`, `load_scoring(path: Path) -> Scoring`, `settings_from_env(env: Mapping[str, str]) -> Settings`.

- [ ] **Step 1:** Run `git init -b main` in the project folder. `.gitignore` covers `.env`, `.venv/`, `__pycache__/`, `.pytest_cache/`, `.ruff_cache/`. `.gitattributes` is `* text=auto eol=lf`. Commit these with the two docs.
- [ ] **Step 2:** Create the public GitHub repository with `gh repo create tonyadhikary/phish-campaign-tracker --public --source . --push`.
- [ ] **Step 3:** Pin dependencies with `pip-compile --generate-hashes`. Runtime: httpx, rapidfuzz, tldextract, psycopg[binary], pyyaml, fastapi, uvicorn, jinja2. Dev: pytest, ruff, pip-audit, pre-commit, pip-tools.
- [ ] **Step 4:** Write the failing tests:

```python
def test_loads_eight_brands():
    assert {b.name for b in load_brands(BRANDS)} == {
        "SBI",
        "HDFC Bank",
        "ICICI Bank",
        "Paytm",
        "PhonePe",
        "IRCTC",
        "India Post",
        "Income Tax Department",
    }


def test_thresholds():
    s = load_scoring(SCORING)
    assert (s.investigate_at, s.alert_at) == (40, 70)


def test_settings_defaults():
    s = settings_from_env({"DATABASE_URL": "postgresql://x"})
    assert s.log_families == ("Sycamore", "Gouda")
    assert (s.db_warn_bytes, s.db_pause_bytes) == (400_000_000, 500_000_000)


def test_missing_database_url_is_named():
    with pytest.raises(ValueError, match="DATABASE_URL"):
        settings_from_env({})
```

- [ ] **Step 5:** Run `pytest tests/test_config.py -v`. Expected: FAIL on import.
- [ ] **Step 6:** Implement `config.py`. `LOG_FAMILIES` is a comma-separated variable. Fill in the configuration:

| Brand | Aliases | Official domains |
|---|---|---|
| SBI | sbi, onlinesbi, yonosbi | sbi.co.in, onlinesbi.sbi, sbi.bank.in, sbicard.com |
| HDFC Bank | hdfc, hdfcbank | hdfcbank.com, hdfc.bank.in |
| ICICI Bank | icici, icicibank | icicibank.com, icici.bank.in |
| Paytm | paytm | paytm.com, paytm.in, paytmbank.com |
| PhonePe | phonepe | phonepe.com |
| IRCTC | irctc | irctc.co.in, irctc.com |
| India Post | indiapost | indiapost.gov.in |
| Income Tax Department | incometax (generic), efiling (generic) | incometax.gov.in |

Check each official domain against the organisation's own site before committing, and correct the table's values in `brands.yaml` if any differ.

Weights: `brand_word` 45, `brand_inside_word` 35, `lookalike` 50, `international_lookalike` 60, `one_phishing_word` 20, `many_phishing_words` 25, `risky_suffix` 15, `brand_in_subdomain` 10.
Phishing words: login, signin, verify, verification, kyc, update, secure, security, account, netbanking, banking, reward, rewards, refund, offer, offers, cashback, support, helpdesk, customercare, blocked, suspend, pan, aadhaar, otp, wallet, claim, delivery, parcel, tracking, booking, ticket, payment, pay.
Risky suffixes: top, xyz, shop, online, site, icu, club, live, vip, buzz, cfd, sbs, click.
Safe suffixes: gov.in, nic.in, bank.in, sbi.

- [ ] **Step 7:** Run the tests. Expected: 4 passed.
- [ ] **Step 8:** Add CI on pushes and pull requests with `permissions: contents: read`, running `ruff check`, `ruff format --check`, `pytest`, `pip-audit -r requirements.txt --require-hashes`, and gitleaks over full history. Pin third-party actions by commit SHA. Pre-commit runs gitleaks and ruff. Dependabot covers pip, docker and github-actions weekly.
- [ ] **Step 9:** Commit `add project settings and automated checks`, push, and confirm with `gh run watch --exit-status`.

### Task 2: Clean and split domain names

**Files:** Create `src/tracker/domains.py`; Test `tests/test_domains.py`

**Interfaces:**
- Produces: `DomainName(full: str, registered: str, suffix: str, subdomain: str, words: tuple[str, ...], registered_words: tuple[str, ...], unicode: str)`; `parse_name(raw: str) -> DomainName | None`; `defang(domain: str) -> str`. `full` is lowercase ASCII without a leading `*.` or `www.`. Words split on dots, hyphens and underscores, and exclude the suffix.

- [ ] **Step 1:** Write the failing tests:

```python
def test_cleans_wildcard_and_www():
    assert parse_name("*.Paytm-KYC.top").full == "paytm-kyc.top"
    assert parse_name("www.paytm-kyc.top").full == "paytm-kyc.top"


def test_splits_indian_suffix():
    d = parse_name("login.sbi-kyc.co.in")
    assert (d.registered, d.suffix, d.subdomain) == ("sbi-kyc.co.in", "co.in", "login")
    assert d.words == ("login", "sbi", "kyc")
    assert d.registered_words == ("sbi", "kyc")


def test_shared_host_keeps_customer_name():
    assert parse_name("paytm-login.vercel.app").registered == "paytm-login.vercel.app"


def test_decodes_international_name():
    raw = "p\u0430ytm.com".encode("idna").decode()
    assert parse_name(raw).unicode == "p\u0430ytm.com"


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "localhost",
        "a\x00b.com",
        "<script>.com",
        "a..com",
        "x" * 64 + ".com",
        "a." * 130 + "com",
        "192.168.1.1",
        "xn--\u00ff.com",
    ],
)
def test_rejects_junk(raw):
    assert parse_name(raw) is None


def test_defang():
    assert defang("a.paytm.top") == "hxxps://a[.]paytm[.]top"
```

- [ ] **Step 2:** Run `pytest tests/test_domains.py -v`. Expected: FAIL on import.
- [ ] **Step 3:** Implement. Use `tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)` so it never uses the internet. If punycode cannot be decoded, set `unicode` to `full`.
- [ ] **Step 4:** Run the tests. Expected: all pass. Commit `add domain cleaning`.

### Task 3: Score names

**Files:** Create `src/tracker/scorer.py`; Test `tests/test_scorer.py`

**Interfaces:**
- Consumes: `Brand`, `Scoring`, `parse_name`.
- Produces: `Score(value: int, brand: str | None, reasons: tuple[str, ...])`; `class Scorer: __init__(brands, scoring); score(name: DomainName) -> Score`.

Rules, in order:
1. Official domains, their subdomains, and names under safe suffixes score 0.
2. For each brand take only its strongest match: international lookalike, lookalike, whole word, then inside a word (aliases of 5 or more letters). Keep the highest-scoring brand.
3. A lookalike means the word equals an alias after swapping `0→o 1→l 3→e 5→s 4→a rn→m vv→w`, or its optimal-string-alignment distance is 1 for aliases of 5 to 7 letters, or up to 2 for 8 or more. Aliases of 4 letters or fewer never use distance.
4. Aliases of 4 letters or fewer, generic aliases, and distance matches on aliases under 8 letters need a companion: a phishing word or risky suffix. Without one the score is 0.
5. Add one phishing-word weight (`many_phishing_words` for two or more different words), the risky-suffix weight, and `brand_in_subdomain` when the match is only outside the registered name. Cap at 100.
6. No brand match always scores 0.

- [ ] **Step 1:** Write the failing tests:

```python
@pytest.mark.parametrize(
    "raw, value, brand",
    [
        ("paytm-kyc-update.top", 85, "Paytm"),
        ("sbi-kyc-verify.com", 70, "SBI"),
        ("paytrn-login.com", 70, "Paytm"),
        ("hdfcbnak.com", 50, "HDFC Bank"),
        ("irctcbooking.com", 35, "IRCTC"),
        ("sbi.login.example.com", 75, "SBI"),
        ("incometax-refund.xyz", 80, "Income Tax Department"),
    ],
)
def test_suspicious(raw, value, brand):
    s = scorer.score(parse_name(raw))
    assert (s.value, s.brand) == (value, brand)
    assert s.reasons


@pytest.mark.parametrize(
    "raw",
    [
        "retail.onlinesbi.sbi",
        "hdfcbank.com",
        "netbanking.hdfcbank.com",
        "eportal.incometax.gov.in",
        "sbi.com",
        "payam.com",
        "incometaxadvisers.in",
        "secure-login-portal.com",
        "mail.example.com",
        "x.cluster-local.microsoft-falcon.net",
        "apply.florencecrittenton.org",
    ],
)
def test_not_flagged(raw):
    assert scorer.score(parse_name(raw)).value == 0


def test_international_lookalike():
    raw = "p\u0430ytm.com".encode("idna").decode()
    assert scorer.score(parse_name(raw)).value == 60


def test_fake_official_suffix_is_flagged():
    assert scorer.score(parse_name("hdfcbank.com.verify-kyc.top")).value >= 70


def test_speed():
    names = [parse_name(f"host{i}.example{i}.com") for i in range(20_000)]
    start = time.perf_counter()
    for n in names:
        scorer.score(n)
    assert time.perf_counter() - start < 5
```

- [ ] **Step 2:** Run `pytest tests/test_scorer.py -v`. Expected: FAIL on import.
- [ ] **Step 3:** Implement. Use `rapidfuzz.distance.OSA`. For international names compare a skeleton built from a small Cyrillic and Greek lookalike table in `scorer.py`. Reasons are plain sentences such as `Looks like "paytm" (found "paytrn")`.
- [ ] **Step 4:** Run the tests. Expected: all pass. Commit `add brand scoring`.

### Task 4: Read certificate logs

**Files:** Create `src/tracker/ctlog.py`, `src/tracker/fetch.py`, `tests/fixtures/names_tile.jsonl`, `tests/fixtures/log_list.json`; Test `tests/test_ctlog.py`, `tests/test_fetch.py`

**Interfaces:**
- Produces in `ctlog.py`: `Shard(name: str, family: str, base_url: str)`; `Entry(index: int, logged_at: datetime, names: tuple[str, ...])`; `TILE = 256`; `select_shards(log_list: dict, families: Sequence[str], now: datetime) -> list[Shard]`; `parse_checkpoint(body: bytes) -> int`; `names_tile_url(shard: Shard, tile: int) -> str`; `parse_names_tile(body: bytes, tile: int) -> list[Entry]`; `class CorruptTile(Exception)`.
- Produces in `fetch.py`: `class Fetcher: __init__(proxy_url: str | None, transport: httpx.BaseTransport | None = None, sleep: Callable[[float], None] = time.sleep); get(url: str) -> bytes`; `class FetchFailed(Exception)`.

- [ ] **Step 1:** Save the fixtures: one real 256-entry names tile, and a log list cut down to the Sycamore and Gouda entries.
- [ ] **Step 2:** Write the failing tests:

```python
def test_selects_current_shards():
    names = {s.name for s in select_shards(LIST, ("Sycamore", "Gouda"), utc(2026, 12, 28))}
    assert names == {
        "Let's Encrypt Sycamore2027h1",
        "IPng Networks Gouda2026h2",
        "IPng Networks Gouda2027h1",
    }


def test_ignores_non_https_shard(): ...  # base URL changed to http:// -> not selected


def test_tile_path():
    s = Shard("x", "Gouda", "https://gouda2027h1.mon.ct.ipng.ch/")
    assert names_tile_url(s, 1234067) == s.base_url + "tile/names/x001/x234/067"


def test_checkpoint():
    assert parse_checkpoint(b"origin\n2081077301\nhash\n\n- sig\n") == 2081077301


def test_parses_real_tile():
    entries = parse_names_tile(FIXTURE, 10)
    assert len(entries) == 256
    assert entries[0].index == 2560
    assert entries[0].logged_at.tzinfo is not None


@pytest.mark.parametrize("body", [b"not json\n" * 256, FIXTURE[:500], b""])
def test_corrupt_tile(body):
    with pytest.raises(CorruptTile):
        parse_names_tile(body, 0)
```

For `Fetcher`, using `httpx.MockTransport` and a recorded `sleep`:
  - `test_retries_429_using_retry_after`: 429 with `Retry-After: 7`, then 200; sleeps `[7]` and returns the body.
  - `test_backoff_then_fails`: always 503; 5 attempts, sleeps `[1, 2, 4, 8]`, then `FetchFailed`.
  - `test_rejects_oversized_body`: a gzip body expanding past 5 MB raises `FetchFailed` without reading it all.
  - `test_does_not_follow_redirects`: a 302 raises `FetchFailed` after one request.

- [ ] **Step 3:** Run both files. Expected: FAIL on import.
- [ ] **Step 4:** Implement. A shard is selected when its state is `usable` and its time range overlaps `now` to `now + 100 days`. Names are the unique values of `DNS`. Requests use a 20-second timeout, cap `Retry-After` at 60 seconds, and send `User-Agent: phish-campaign-tracker (student project)`.
- [ ] **Step 5:** Run the tests. Expected: all pass. Commit `add certificate log reader`.

### Task 5: Store sites, positions and gaps

**Files:** Create `db/01-schema.sql`, `db/02-roles.sh`, `src/tracker/db.py`, `compose.test.yaml`, `tests/conftest.py`; Modify `.github/workflows/ci.yml`; Test `tests/test_db.py`

**Tables:**
- `sites`: id, domain (unique), registered, brand, score (0 to 100), reasons jsonb, cert_names text[] (at most 100), logged_at, detected_at, source_log. `cert_names` is stored now because phase 3 needs it and it cannot be recovered later.
- `positions`: log_name (primary key), family, next_index, tree_size, last_entry_at, updated_at.
- `gaps`: id, log_name, from_index, to_index, reason (`too_old` or `corrupt_tile`), created_at.
- `daily_counts`: day and log_name (primary key), entries, names, rejected, kept.
- `collector_state`: a single row with state (`running`, `catching_up`, `paused_storage`, `stopped`), message, updated_at.

**Interfaces:**
- Consumes: `Entry`, `Score`, `DomainName`.
- Produces: `Hit(name: DomainName, score: Score, cert_names: tuple[str, ...], logged_at: datetime)`; `BatchCounts(entries: int, names: int, rejected: int, kept: int)`; `Position(next_index: int, tree_size: int, last_entry_at: datetime | None)`; and `class Store`:
  - `__init__(url: str)`, `close() -> None`, `claim_collector() -> bool`
  - `position(log_name: str) -> Position | None`
  - `save_batch(shard: Shard, next_index: int, tree_size: int, last_entry_at: datetime | None, hits: Sequence[Hit], counts: BatchCounts) -> None`
  - `skip_to(shard: Shard, next_index: int, tree_size: int, reason: str) -> None`
  - `set_state(state: str, message: str = "") -> None`, `size_bytes() -> int`
  - `prune(now: datetime, all_low: bool = False) -> int`, `compact() -> None`
  - `sites(min_score: int, brand: str | None, limit: int, offset: int) -> list[dict]`, `site(site_id: int) -> dict | None`, `health_rows() -> dict`

- [ ] **Step 1:** `compose.test.yaml` runs PostgreSQL 17 Alpine on `127.0.0.1:55432` with its data in memory. CI uses the same image as a service. `conftest.py` gives each test an empty schema.
- [ ] **Step 2:** Write the failing tests:
  - `test_batch_saves_hits_and_position_together`: a batch with one invalid hit raises, and both `position()` and `sites()` are unchanged.
  - `test_repeated_batch_does_not_duplicate`: the same batch twice gives one site, with the original `detected_at` and the higher score.
  - `test_position_never_moves_back`: saving 100 then 50 leaves 100.
  - `test_skip_records_gap`: `skip_to` from 256 to 1024 with `too_old` gives one gap row (256, 1024) and position 1024.
  - `test_second_collector_is_refused`: the second `Store.claim_collector()` returns `False`, and `True` after the first closes.
  - `test_prune`: of scores 39 and 40, both 8 days old, only 39 is deleted. A 39 that is 6 days old stays unless `all_low=True`.
  - `test_web_role_cannot_write`: connecting as `tracker_web`, an insert raises `InsufficientPrivilege`.
- [ ] **Step 3:** Run `docker compose -f compose.test.yaml up -d --wait`, then `pytest tests/test_db.py -v`. Expected: FAIL on import.
- [ ] **Step 4:** Implement. All values are query parameters. `claim_collector` uses a session advisory lock. `compact` runs `VACUUM FULL sites`, since plain deletes do not shrink the measured size. `02-roles.sh` creates `tracker_collector` (read and write) and `tracker_web` (select only) from environment passwords.
- [ ] **Step 5:** Run the tests. Expected: all pass. Commit `add storage`.

### Task 6: Collection loop

**Files:** Create `src/tracker/collector.py`; Test `tests/test_collector.py`

**Interfaces:**
- Consumes: everything produced by Tasks 1 to 5.
- Produces: `class Collector: __init__(settings, store_factory: Callable[[], Store], fetcher: Fetcher, scorer: Scorer, clock: Callable[[], datetime]); step(shard: Shard) -> bool; maintain() -> None; run(stop: threading.Event) -> None`; `find_index_at(fetcher, shard, tree_size: int, when: datetime) -> int`; `main() -> int`, run by `python -m tracker.collector`. `step` returns `True` when more full tiles are waiting.

Behaviour:
- A new shard starts at its newest full tile. Only full 256-entry tiles are read.
- A step reads up to 16 tiles, with 4 connections shared per family, then saves once.
- If the next entry is over 24 hours old, binary-search the tile timestamps and `skip_to` with `too_old`.
- Names scoring 20 or more are kept. The rest are only counted.
- The log list refreshes every 6 hours. A failed refresh keeps the previous list.
- When caught up, wait 15 seconds. When over 10 minutes behind, the state is `catching_up`.
- `maintain` runs hourly: prune, then check the size. At the pause limit it calls `prune(all_low=True)` and `compact`; if still over, the state is `paused_storage` and reading stops until the size falls below the warning level.
- SIGTERM finishes or abandons the current batch within 10 seconds, then sets `stopped`.

- [ ] **Step 1:** Write the failing tests, using a fake log built on `MockTransport`, the test database, and a fixed clock:
  - `test_collects_and_resumes`: 3 tiles with one `paytm-kyc-update.top`; one site saved, position 768; a new `Collector` fetches no tile again.
  - `test_crash_before_save_repeats_batch`: `save_batch` raises once; the next step saves the site with no gap.
  - `test_long_stop_skips_and_records_gap`: position 30 hours old; the new position is the first tile within 24 hours, with one `too_old` gap.
  - `test_short_stop_has_no_gap`: position 8 hours old; everything is read and there are no gaps.
  - `test_corrupt_tile_is_skipped_after_five_attempts`: exactly that tile becomes a `corrupt_tile` gap, and later tiles are read.
  - `test_network_failure_never_skips`: every tile request returns 503; position unchanged, no gap, and the loop survives.
  - `test_reconnects_after_lost_database_connection`: the connection is terminated between steps; the next `run` cycle saves normally.
  - `test_smaller_checkpoint_is_ignored`: tree size falls from 1024 to 512; position unchanged and no error.
  - `test_junk_names_are_counted`: one NUL name in a tile; `rejected` is 1 and the other 255 entries are processed.
  - `test_pauses_at_size_limit`: `size_bytes` patched to 500 MB; the state is `paused_storage` and no tile is requested.
- [ ] **Step 2:** Run `pytest tests/test_collector.py -v`. Expected: FAIL on import.
- [ ] **Step 3:** Implement to the behaviour above. `main` exits with code 2 and `Another collector is already running` when the claim fails.
- [ ] **Step 4:** Run the tests. Expected: all pass. Commit `add collection loop`.

### Task 7: Local page and health

**Files:** Create `src/tracker/health.py`, `src/tracker/web.py`, `src/tracker/templates/{base,sites,site,health}.html`, `src/tracker/static/style.css`; Test `tests/test_health.py`, `tests/test_web.py`

**Interfaces:**
- Consumes: `Store.sites`, `Store.site`, `Store.health_rows`, `defang`.
- Produces: `FamilyHealth(family: str, status: str, last_entry_at: datetime | None, behind_seconds: int | None)`; `assess(rows: dict, now: datetime) -> list[FamilyHealth]`; `create_app(store: Store, clock: Callable[[], datetime]) -> FastAPI`; routes `/` (sites, with brand and minimum-score filters), `/sites/{id}`, `/health`, `/healthz`.

Status per family uses its freshest shard: `ok`; `catching_up`; `quiet` when no batch was saved for 5 minutes while the collector should be running; `paused`; `stopped`. Judging the family avoids false warnings from an expiring shard.

- [ ] **Step 1:** Write the failing tests:
  - `test_quiet_after_five_minutes`: 4:59 gives `ok`, 5:01 gives `quiet`.
  - `test_old_quiet_shard_does_not_warn`: Gouda2026h2 is silent and Gouda2027h1 is fresh, giving `ok`.
  - `test_deliberate_stop_is_not_quiet`: state `stopped` gives `stopped`.
  - `test_site_page_is_safe`: with a stored reason of `<script>alert(1)</script>`, the page has no `<script`, shows `hxxps://paytm-kyc[.]top`, and has no `href` containing that domain.
  - `test_security_headers`: every page sends `Content-Security-Policy: default-src 'none'; style-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`.
  - `test_filters_reject_bad_input`: `/?min_score=abc` gives 422, and `/?min_score=999` gives 422.
  - `test_unknown_site`: `/sites/999999` gives 404.
  - `test_empty_state`: `/` with no sites says `No suspicious sites yet`.
- [ ] **Step 2:** Run both files. Expected: FAIL on import.
- [ ] **Step 3:** Implement. The list shows 50 per page, newest first, defaulting to scores of 40 and above. Health shows each family, the last 10 gaps, today's counts, and database size against 500 MB. Turn off the FastAPI documentation pages.
- [ ] **Step 4:** Run the tests. Expected: all pass. Commit `add local page and health`.

### Task 8: Locked-down containers and laptop commands

**Files:** Create `Dockerfile`, `.dockerignore`, `docker/proxy/Dockerfile`, `docker/proxy/squid.conf`, `docker/frontdoor/nginx.conf`, `compose.yaml`, `tracker.ps1`; Modify `.github/workflows/ci.yml`; Test `tests/safety/test_compose.py`, `tests/safety/check_isolation.sh`

| Service | Networks | Memory |
|---|---|---|
| db | data | 384 MB |
| collector | data, outbound | 256 MB |
| web | data, page | 192 MB |
| proxy | outbound, internet | 96 MB |
| frontdoor | page, edge | 48 MB |

`data`, `outbound` and `page` are internal networks. Only the proxy joins `internet`, and only the front door joins `edge`. The total is 976 MB.

- [ ] **Step 1:** Write `test_compose.py` against `docker compose config --format json`. For every service assert: non-root user; `read_only`; `cap_drop` is `ALL`; `no-new-privileges`; memory, CPU and process limits; `restart` is `no`; log size limit of 10 MB with one file; no host-folder mounts; no Docker socket. Also assert that the only published port in the file is `127.0.0.1:8080`, that total memory is at most 1.5 GB, and that the three networks are internal.
- [ ] **Step 2:** Write `check_isolation.sh`, run against the live stack from inside the collector. It exits non-zero unless all are true:
  - direct connection to `1.1.1.1:443` fails
  - `https://example.com` through the proxy is refused with 403
  - `http://www.gstatic.com` through the proxy is refused (443 only)
  - `host.docker.internal` cannot be reached directly, and is refused through the proxy
  - `https://www.gstatic.com/ct/log_list/v3/log_list.json` through the proxy succeeds
- [ ] **Step 3:** Run `pytest tests/safety -v`. Expected: FAIL, no compose file.
- [ ] **Step 4:** Implement. One Python image on `python:3.13-slim` serves collector and web. The proxy is Alpine with Squid, caching off, `CONNECT` only, and the three hosts from Global Constraints. Pin base images by digest. Temporary folders use `tmpfs`. Set PostgreSQL `max_wal_size=128MB`.
- [ ] **Step 5:** Implement `tracker.ps1 <command>`:
  - `setup`: creates `.env` with random passwords, and never overwrites an existing one
  - `start`: builds if needed, starts, waits for health, prints `http://127.0.0.1:8080`
  - `stop`: stops everything and keeps data
  - `status`: container state, plus image, database and log sizes against 2 GB
  - `clean`: removes this project's unused images by project label only; never prunes globally or removes the data volume
- [ ] **Step 6:** Run `pytest tests/safety -v`, `./tracker.ps1 setup`, `./tracker.ps1 start`, then `check_isolation.sh`. Expected: all pass, and the page loads.
- [ ] **Step 7:** Add a CI job that builds the images, scans them with Trivy (fail on fixable critical and high findings), starts the stack, and runs `check_isolation.sh`.
- [ ] **Step 8:** Commit `add locked-down containers and commands`, push, and confirm CI passes.

### Task 9: Prove it on live data

**Files:** Modify `README.md`, `config/scoring.yaml` if tuning is needed; Create `docs/phase-1-results.md`

- [ ] **Step 1:** Run `./tracker.ps1 start`. Within 5 minutes both families show `ok` or `catching_up`, and today's counts rise.
- [ ] **Step 2:** Stop for at least one hour, then start. Confirm it catches up and records no gap.
- [ ] **Step 3:** Stop the collector with `docker compose kill collector`. The health page shows `quiet` after 5 minutes. Start it again and confirm recovery.
- [ ] **Step 4:** Once 24 hours of log data are covered, record entries read, names, sites at 40 and 70, catch-up speed, daily download, peak memory, and total storage.
- [ ] **Step 5:** Review up to 100 sites scoring 40 or more by name only, never by visiting them. For each false alarm add a failing scorer test, then tune.
- [ ] **Step 6:** If storage exceeds 2 GB, report it and cut image size before calling the phase done.
- [ ] **Step 7:** Write the README (what it does, setup, safety, limits) and the measured results. Do not publish full lists of suspected sites. Commit `document phase 1 results` and push.

**Phase 1 is done when:** 24 hours of log data are covered across at least one stop and restart, no gap is unrecorded, the isolation check passes, storage is within 2 GB, and CI is green.
