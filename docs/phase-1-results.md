# Phase 1 results

Measured on 2026-12-28 on the target laptop. The 24-hour run is **not finished**, so these are early figures from the first hour of use.

## Behaviour checks

| Check | Result |
|---|---|
| Collector ended abruptly | Health changed from "Receiving data" at 4 minutes to "Source has gone quiet" by 5 minutes 15 seconds |
| Restart after an hour's backlog (simulated by moving the saved position back) | Caught up, with no gaps |
| Catch-up speed | About 1,100 to 2,000 entries a second for Sycamore and 1,400 for Gouda |
| Isolation | 13 of 13 checks passed; an address with a false reverse name is also refused |

## Resources

| | Measured | Limit |
|---|---|---|
| Memory, all five containers | About 155 MB | 976 MB |
| Images (unpacked, as listed by Docker) | About 770 MB | |
| Database volume | 49 MB | 500 MB for the database |
| Total storage | About 820 MB | 2 GB |

Temporary space used while building images is not included.

## Scoring

The first 2.29 million entries held 3.74 million names (the simulated backlog was read twice, so there is some double counting). Of these, 181 were unusable and 91 matches were found, which came to 38 different sites.

Reading those 38 names showed that at least 12 of the 31 scoring 40 or more were false alarms. Most came from three rules: "onlinesbi" matching ordinary "online..." words, "payt" matching Paytm, and the encoded form of foreign-letter names. Each became a failing test before the rules were changed.

This sample is too small for a precision figure, and names alone cannot prove that a site is harmful.

One early pattern stands out: several `.ph` names combine unrelated brands, such as a bank with a shop or a hotel. They are a good first test for campaign grouping in phase 3.

## Still to do

- Cover 24 hours of log data across at least one real stop and restart of an hour or more.
- Record peak memory, daily download, and total matches over that period.
- Review up to 100 sites scoring 40 or more.
