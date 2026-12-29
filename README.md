# Phish Campaign Tracker

Finds suspected phishing sites that imitate Indian brands, using public certificate logs. It then collects public evidence about each one. It runs on a laptop at no cost. A later phase will group related sites into campaigns.

**Status:** phase 1 (live collection) is measured. Phase 2 (investigation) works on live data without keys; scans and alerts are not tested live yet ([results so far](docs/phase-2-results.md)). See the [design](docs/superpowers/specs/2026-12-28-phish-campaign-tracker-design.md) and [measured results](docs/phase-1-results.md).

## How it works

Every public website certificate is recorded in public logs. The tracker reads new names from two of those logs, scores how closely each one imitates a protected brand, and saves the suspicious ones.

```
certificate logs -> proxy (approved services only) -> collector + scorer -> PostgreSQL -> local page
approved lookup services <- second proxy <- investigator <-> PostgreSQL
```

- **It catches up.** The logs are permanent, so after a stop of up to 24 hours it continues where it left off. Anything it has to skip is recorded as a gap.
- **It explains itself.** Every score from 0 to 100 comes with its reasons.
- **It notices silence.** The health page warns when a source delivers nothing for 5 minutes.

## Run it

You need Windows with Docker Desktop. In PowerShell, from this folder:

```powershell
powershell -ExecutionPolicy Bypass -File tracker.ps1 start
```

Then open <http://127.0.0.1:8080>. The first start creates `.env` with random passwords.

| Command | What it does |
|---|---|
| `start` | Builds if needed and starts everything |
| `stop` | Stops everything and keeps the data |
| `status` | Shows what is running and how much storage it uses |
| `clean` | Removes this project's old images, and nothing else |

To halve the download, set `LOG_FAMILIES=Gouda` in `.env`. Brands are in [`config/brands.yaml`](config/brands.yaml) and scoring weights in [`config/scoring.yaml`](config/scoring.yaml).

## Investigate

Investigating is off until you choose a mode. Set `INVESTIGATE` in `.env`, then run `start` again.

| Mode | What it does |
|---|---|
| `off` | Nothing is looked up |
| `lookups` | Looks up addresses, network owners, registration dates, existing urlscan results and blocklists |
| `full` | Also asks urlscan for **public** scans of sites scoring 70 or more, and sends Discord alerts |

All keys are optional and free. Without one, the page says that evidence is unavailable. Put them in `.env`, which is never committed: `URLSCAN_API_KEY`, `SAFE_BROWSING_API_KEY` and `DISCORD_WEBHOOK_URL`.

## Safety

- The tracker never opens a suspected site. Only bare domain names are sent to lookup services, and urlscan visits the page instead of this computer.
- Personal details of domain owners are never stored.
- The collector and investigator have no direct internet access. Each has its own proxy with its own short list of approved services, and [a check](tests/safety/check_isolation.sh) proves that others are refused.
- The page is only reachable from the same computer, and addresses are shown in a form that cannot be clicked.
- Containers run without administrator rights, with read-only files, memory limits, and no access to Windows folders.

## Limits

- A score is a reason to look closer, not proof that a site is criminal.
- Two logs do not contain every certificate, and sites without a new certificate are missed.
- Catching up takes time. After a 7.5-hour stop, one source needed about 6 hours.
- Only domain names are checked, so a brand that appears only in a page path is missed.

## Development

```powershell
python -m venv .venv
.venv\Scripts\pip install --require-hashes -r requirements-dev.txt
docker compose -f compose.test.yaml up -d --wait
.venv\Scripts\pytest
```

The tests use recorded data and never go online. Every push also runs formatting checks, a secret scan, a dependency audit, image scans, and the isolation check on a live stack.
