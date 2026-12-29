# Phase 2 results

**In progress.** Lookups without keys are measured below. Scans, Google Safe Browsing, Discord alerts and the 24-hour run have not been tested live yet.

Measured on the target laptop on 29 December 2026, on the 166 saved sites scoring 40 or more.

## Evidence found without keys

| Evidence | Found | Not found or unavailable | Still waiting |
|---|---|---|---|
| Address and network | 156 | 7 have no address | 3, because the domain's own servers did not answer |
| Registration | 92 | 74 | 0 |
| Existing urlscan result | 9 | 93 | 64, held back by urlscan's hourly limit |

- **Most `.ph` findings were not real sites.** 48 of the 166 names are probably not registered. The `.ph` registry gives an address to every name, even made-up ones.
- **Registration has gaps.** `.ph` offers no public lookup (51 sites), 14 sites are on shared platforms, and 9 use other endings that are not covered.
- **Recent registration was rare.** One site gained the 15 points for a domain registered within 30 days of its certificate.
- **First sign of a campaign.** Four names imitating India Post share one address on a domain parking network. Three of their domains were registered within one second of each other. Phase 3 will look for links like this. Parked names show no working phishing page.
- **OpenPhish.** Its free list held 263 host names. None mentioned a protected brand, and none matched a saved site.

## Checks

| Check | Result |
|---|---|
| 10 sites compared with other lookup services | All 10 addresses and all 10 registration dates match |
| Isolation of both containers | 31 of 31 pass |
| Falsely named addresses at both proxies | Refused |
| Upgrade from phase 1 | No site, position or gap changed |
| urlscan's hourly limit | Reached after about 6 minutes; lookups paused as asked and lost nothing |

Address and registration lookups for all 166 sites took about 8 minutes.

## Independent review

A separate reviewer read the whole branch. It found no critical problem, no way for a key to leak, and no contact with a suspected site. Five important problems were fixed with tests first:

1. A refused urlscan key lost page evidence for good.
2. One name that Google cannot read stopped all blocklist checks.
3. Lookups were abandoned after repeated failures, such as while offline.
4. A site with no address at first was never scanned once it had one.
5. A site could be alerted or scanned before its address was checked.

Known and left for later: an unregistered name is not checked again after 7 days, a message that Discord rejects would hold up later alerts, and the investigator stops if the database takes over 10 seconds to appear at start.

## Still to measure

- The first scan, the first alert and Google's test address, each with a key
- 24 hours in `full` mode with one stop: nothing lost and nothing sent twice
- A search of all logs and the database for each key
- Peak memory and storage over that day
