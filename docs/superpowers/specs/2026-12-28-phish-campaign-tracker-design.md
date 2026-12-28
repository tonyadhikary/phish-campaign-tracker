# Phishing Campaign Tracker: design

Status: approved 2026-12-28.

## Intent

A minor project (3 credits, solo, due February 2027, wanted sooner) combining OSINT and DevOps. It replaces `osint_tdf`, whose live alerts never appeared because the public CertStream server accepts connections but sends no data.

The system finds websites imitating Indian brands, collects public evidence about them, and groups sites that appear to be run together. The headline is campaigns and measured results, not a stream of single-domain alerts.

## Goals

1. Detect lookalike domains for a configured list of Indian brands from live public data.
2. Group related sites into campaigns, and show why each link was made.
3. Measure results: precision of alerts, and detection time compared with public blocklists.
4. Run entirely on the student's Windows laptop at zero cost.
5. Never load a suspected phishing site from the laptop.
6. Show real DevOps practice: automated tests, security scans, image builds, monitoring, and recovery from failure.

## Non-goals

- Running malicious packages or any malware. A read-only package hunter is a possible later extension.
- Active scanning, exploiting, or logging in to any site.
- Automatically sending takedown reports.
- Cloud hosting, Kubernetes, multiple users, or public access to the dashboard.

## Anti-goals

- Fake data presented as live. Replays use recorded real data and are labelled as replays.
- A silent failure. If a source stops, the system must say so.
- Claims that a site is criminal. The wording is "suspected", with reasons.

## Constraints and measurements

Measured on 2026-12-28:

| Finding | Consequence |
|---|---|
| Laptop: 15.7 GB RAM with 1.6 GB free at the time, 12 logical CPUs, 108 GB disk free | All default containers together are capped at 1.5 GB. No OpenSearch. |
| Some certificate logs publish names-only files at about 24 bytes per entry, against about 600 for full entries | Use names-only files: roughly 1 GB per day for two logs instead of about 25 GB |
| Let's Encrypt Sycamore grew 289 entries/s and could be read at 742/s with 4 connections; IPng Gouda grew 203/s and read at 1,054/s | An 8-hour sleep takes about 5 hours to catch up at these speeds |
| Geomys Tuscolo returned "too many requests" | Respect rate limits and back off; do not use this log |
| The old rules flagged 1,150 of 10,926 real names, all as high | Scoring must replace yes/no keyword rules |

These are short samples, so phase 1 repeats them over a longer run.

## Approaches considered

1. **Fix the feed** with a self-hosted CertStream server. Least work, but a common project, and a server that streams only new entries leaves gaps whenever the laptop sleeps.
2. **Campaign tracker** reading certificate logs directly. More work, stronger result. **Chosen by the student.**
3. **Combine with a malicious package hunter.** Two different detectors for one person to build, with weak links between them. Deferred.

For hosting: a cloud server would run all day but costs money or depends on a free tier. **The student asked for local running to reduce cost.** The certificate logs are permanent, so the collector saves its position and catches up after the laptop wakes.

## How it works

```
certificate logs -> collector -> scorer -> PostgreSQL <- dashboard (localhost only)
                                              |
                                     investigator -> grouper -> Discord (optional)
                                              |
                             outbound proxy: approved services only
```

### Collector
- Reads names-only files from two logs: Let's Encrypt Sycamore and IPng Gouda, using the active time-range shards from Google's published log list.
- Saves its position only after a batch is stored, so a crash repeats work instead of losing it. Duplicate domains are ignored.
- Uses at most 4 connections per log, and backs off on errors and rate limits.
- If the backlog exceeds 24 hours, it skips to 24 hours ago and records the gap. Gaps appear on the dashboard and in the results.
- Only names passing a cheap first filter are stored. All others are counted and discarded.

### Scorer
- Produces 0 to 100 with a list of reasons. Weights live in one configuration file.
- Signals: brand name as a whole word, lookalike spelling (edit distance, swapped characters, international characters), phishing words alongside a brand, risky endings, and later domain age.
- Each brand has a list of official domains that are never flagged.
- Phishing words alone never cause an alert.
- Short brands such as SBI need an exact whole-word match plus another signal, because fuzzy matching on three letters is mostly noise.
- Starting brands: SBI, HDFC Bank, ICICI Bank, Paytm, PhonePe, IRCTC, India Post, Income Tax Department.
- Starting levels: 40 and above is investigated, 70 and above alerts. Both are tuned on real data.

### Investigator
- DNS records through Cloudflare's encrypted DNS service.
- Registration data through RDAP. Personal registrant data is not stored.
- Network owner through Team Cymru's DNS service.
- Page evidence through urlscan.io: search for an existing scan first, and submit a new one only for scores of 70 and above. urlscan visits the site; the laptop does not.
- Submits bare domain names only. Scans on the free plan are treated as public, so nothing private is ever submitted.
- Reads its remaining urlscan quota at run time and queues work when it runs out. The free daily limit is not published clearly, so no fixed number is assumed.
- Works without a urlscan key, with page evidence marked as unavailable.

### Grouper
Links two sites when their combined evidence passes a threshold:

| Evidence | Strength |
|---|---|
| Same uncommon page-structure fingerprint or page icon | Strong |
| Listed in the same certificate (excluding shared-hosting certificates) | Strong |
| Same IP address, if few unrelated sites use it | Medium |
| Same nameservers, registrar and registration day | Medium |
| Similar naming pattern | Weak |

One strong link, or two medium links, joins sites. Weak evidence only supports other links. Large shared services such as Cloudflare never count as a link. Every link stores its reasons.

### Dashboard
- Pages: overview, suspicious sites, site details, campaign map, and system health.
- The campaign map shows sites, servers and certificates as a clickable network.
- Suspicious addresses are shown in disabled form (`hxxps://example[.]com`) and are never clickable.
- An evidence report can be exported for a person to review and send. This is built only if time allows.

### Alerts
Discord receives sites scoring 70 or above and new campaigns. There is one alert per site, with a rate limit. It also receives "source has gone quiet" warnings.

## Keeping the laptop safe

| Risk | Protection |
|---|---|
| Opening a phishing site | Containers that handle outside data have no direct internet access. Their only way out is a proxy that allows a short list of approved services. An automated test proves other sites are blocked. |
| Harmful page content | Raw page code is fingerprinted in memory and discarded. It is never displayed, run or saved to Windows. |
| Harmful text in domain names or page titles | All outside text is escaped, and the dashboard blocks inline and external scripts. |
| Others on the Wi-Fi reaching it | A small front-door container that holds no data or keys listens on `127.0.0.1` only and passes requests to the isolated dashboard. The database has no published port. |
| A compromised container | Non-root users, read-only file systems, all special privileges removed, no Windows folders shared, no access to Docker itself. |
| Slowing the laptop | Memory, CPU and process limits on every container. One command stops everything. |
| Leaked keys | Keys stay in an ignored `.env` file. Secret scanning runs before commits and on GitHub. |
| Vulnerable dependencies | Versions are pinned and images are scanned. |
| Someone running code through GitHub | No GitHub runner is installed on the laptop. |

This greatly reduces risk but cannot make it zero. Windows and Docker Desktop must be kept up to date.

## Running and storage

The student will stop the containers regularly, so stopping is normal use, not a failure.

- One command starts everything and one stops it. Data and the reading position survive a stop.
- After a stop of up to 24 hours the collector catches up. After a longer stop it skips ahead and records the gap.
- Containers do not start by themselves with Windows or Docker.
- Target: 2 GB in total for images, database and logs, checked in phase 1. Small base images are used, and all Python parts share one image. The optional Prometheus and Grafana add-on is outside this limit and is removed after use. The health page shows current use.
- The database has a 500 MB limit: a warning at 400 MB, and collection pauses at 500 MB.
- Sites scoring below 40 are deleted after 7 days. Higher-scoring sites and campaigns are kept. Downloaded log files are processed in memory and never saved.
- Container logs are capped at 10 MB per container.
- A clean-up command removes only this project's old images. It never touches other projects' containers or data.
- Docker's virtual disk on Windows may not shrink after data is deleted, so the limits aim to prevent growth in the first place.

## Repository

A new, separate public GitHub repository. `osint_tdf` stays unchanged.

## Cost

Target: Rs 0. Everything uses open-source software, free tiers, or public data. No service needs a payment card in this design. If a service asks for one, that feature is dropped or replaced.

The student creates and holds the free accounts: urlscan.io, Google Safe Browsing (needed from phase 2), and a Discord webhook. The remaining costs are electricity and roughly 1 GB of internet data per day while collecting. A setting reduces collection to one log.

## DevOps

- **Every push:** formatting checks, tests, secret scan, dependency and image scan, image build. GitHub Actions on a public repository.
- **Release:** passing images are published to GitHub's free container registry.
- **Update on the laptop:** one command pulls the tested version, checks its health, and returns to the previous version if the check fails. GitHub does not deploy to the laptop directly, since that would need a remote runner on it.
- **Monitoring:** Prometheus and Grafana as an optional add-on, with a separate 512 MB cap. Basic health and the "no data for 5 minutes" alert work without them.
- **Failure demo:** stop the collector, show the alert, restart it, and show it catching up with no lost data.

## Measuring results

- **Precision:** hand-label at least 100 random alerted sites, or all of them if there are fewer. Report the share that are truly suspicious.
- **Known-phishing check:** run Indian-brand entries from OpenPhish through the scorer and report how many it catches.
- **Detection time:** check each alerted site against Google Safe Browsing on a schedule, and compare first-seen times with OpenPhish. Report the number listed later, the median difference, and the number never listed. Missing listings are not counted as wins.
- **Stopped time:** detection and blocklist checks only happen while the containers run. Report certificate time and detection time separately, and leave out of the comparison any site whose blocklist status was unknown because of a stop.
- **Grouping:** hand-check every campaign of three or more sites.
- Results are reported whatever they show, along with collection gaps and sample sizes.

Known limits: two logs do not contain every certificate; sites without a new certificate are missed; brand names in a page path rather than a domain are missed; and the number of blocklist matches may be small.

Both blocklists are for non-commercial use, which fits a college project. Their raw data is not published in the repository.

## Technology

| Part | Choice | Why |
|---|---|---|
| Language | Python | Continues the student's existing work |
| Storage and job queue | PostgreSQL | One small service replaces OpenSearch and RabbitMQ |
| Dashboard | FastAPI, server-rendered pages, Cytoscape.js stored locally | Light, with no separate front-end build |
| Outbound proxy | Squid with an approved list | Makes the safety claim testable |
| Packaging | Docker Compose | Runs locally with one command |

## Phases

1. **Live collection:** collector, scorer, database, a basic list page, laptop protections, and automated checks. Done when it has covered 24 hours of log data across at least one stop and restart, with no unrecorded gap, and the blocked-site test passes.
2. **Investigation:** DNS, registration, network, urlscan, and Discord alerts. Done when a real high-scoring site has a complete evidence page.
3. **Campaigns:** fingerprints and grouping. Done when real groups are formed and hand-checked.
4. **Dashboard and monitoring:** campaign map, health page, Grafana, one-command update, and failure demo.
5. **Results:** blocklist comparison, labelling, recorded replay, and report figures. The blocklist checks start collecting during phase 2, so data builds up early.

Each phase ends in something that can be demonstrated, followed by an explanation of what was built. Evidence reports, then the read-only package hunter, are added only after phase 5.

## Testing

- Scorer: labelled lookalikes, official domains, and ordinary names, including the false alarms found in the old rules.
- Collector: recorded files, restart from a saved position, duplicates, rate limits, and gaps.
- Investigator: recorded service replies, including failures and missing keys.
- Grouper: known related and unrelated sets, especially shared hosting.
- Safety: blocked-site test, no public ports, non-root containers, and escaped harmful text.

Automated tests use recorded data, so they do not depend on outside services.

## Left to the builder

Database layout, module boundaries, exact score weights, fingerprint method, visual styling, and the final project name. The current name is a working title.
