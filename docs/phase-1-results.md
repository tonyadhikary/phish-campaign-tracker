# Phase 1 results

Measured on the target laptop on 28 and 29 December 2026. The run covered 24 hours of log data, from 12:20 UTC on 28 December to 12:22 UTC on 29 December, with no gaps recorded.

## Behaviour checks

| Check | Result |
|---|---|
| Planned stop of 65 minutes | Caught up, with no gaps |
| Unplanned stop of about 7.5 hours | Caught up, with no gaps |
| Collector ended abruptly | Health changed from "Receiving data" at 4 minutes to "Source has gone quiet" by 5 minutes 15 seconds |
| Isolation | 13 of 13 checks passed; an address with a false reverse name is also refused |

The unplanned stop happened when Windows Update restarted the laptop overnight. The database recovered by itself from the sudden shutdown, and the collector continued from its last saved position once it was started again. The tracker does not start by itself after a restart.

## Catching up

| After the 7.5-hour stop | Backlog | Time to catch up |
|---|---|---|
| Sycamore (Let's Encrypt) | 6.4 million entries | About 1 hour 20 minutes |
| Gouda (IPng Networks) | 5.1 million entries | About 6 hours |

Gouda averaged roughly 430 entries a second here, although it reached about 1,600 a second after the shorter stop. Its server answered some requests with "too many requests" (status 429), so its own limit is the likely cause, but this was not investigated further.

At that speed, a stop close to 24 hours would take Gouda most of a day to recover from. Shorter stops are safer.

## Volume

| | Measured |
|---|---|
| New log entries, 12:46 UTC to 12:23 UTC the next day | 39.1 million |
| Names read | About 68.6 million (includes about an hour read twice during an earlier test) |
| Unusable names | 2,822 |
| Different sites kept | 257 |
| Download | About 1.2 GB for the day |

The download figure is what the collector received. A few minutes before the unplanned restart are missing from it.

## Resources

| | Measured | Limit |
|---|---|---|
| Peak memory, all five containers | 238 MB | 976 MB |
| Images (unpacked, as listed by Docker) | 768 MB | |
| Database volume | 66 MB | 500 MB for the database |
| Total storage | About 834 MB | 2 GB |

Memory was read every 5 minutes, so a short spike could have been missed. No readings exist for the unplanned stop. Temporary space used while building images is not included.

## Scoring

All 163 sites scoring 40 or more were reviewed by name only. None was visited. At least 30 (18%) were clear false alarms:

- other real organisations, such as a different bank whose name is spelled like a protected one
- ordinary words close to "efiling" and "incometax"
- a short brand name appearing by chance inside random text
- addresses that Microsoft's security proxy creates when staff open the real site

Each kind became a failing test before the rules were changed.

| | Before tuning | After tuning |
|---|---|---|
| Score 40 or more | 163 | 133 |
| Score 70 or more | 20 | 10 |

The "after" figures come from re-scoring the same sites, so they show the effect of the change, not accuracy on new data. Some of the remaining 133 are probably harmless too, such as test systems run by companies that work with these brands. Names alone cannot settle that. Phase 2 adds the evidence needed to judge them.

**Correction, 29 December 2026.** An earlier version of this page suggested that the 51 names ending in `.ph` could be a campaign. A DNS check does not support that. The `.ph` registry gives an address to names nobody has registered, and 48 of the 51 had that same address and no nameservers of their own. The other 3 had no address. They are probably not registered sites, so 85 or fewer of the 133 are worth investigating. Phase 2 detects this automatically.
