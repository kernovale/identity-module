# M3 Checkpoint B: Spike Results
**Status: accepted by the maintainer on 2027-01-02:** B1 to B3 as recommended. The specifications now contain them, and M3.2 has started. Background: [plan](M3-PLAN.md), [decisions of Checkpoint A](M3-CHECKPOINT-A.md).

The design of Checkpoint A holds in all four spikes. Three points needed a decision.

## Results
| Spike | Question | Result |
|---|---|---|
| [SP-005](../technical-spikes/SP-005.md) | Do all token rules hold with ES256? | Yes. Checking a token takes 0.05 ms on an Apple M4. This closes the M1 gate "ES256" |
| [SP-003](../technical-spikes/SP-003.md#m3-extension-sessions-lockout-and-devices) | Do lockout, devices, sessions and refresh hold in real races? | Yes, on the candidate tables, from two pools |
| [SP-004](../technical-spikes/SP-004.md#m3-extension-login-registration-and-timing) | Does the load stay bounded, and does the fixed time hide the account? | Yes. Without the fixed time, the database work alone tells an unknown address from a real one in most or nearly all cases (separation 0.82 to 1.00). With it, no difference could be measured, also with parallel logins for one account |
| [SP-009](../technical-spikes/SP-009.md) | Do cookies and CSRF behave as designed in browsers? | Yes, in Chromium and WebKit |

| Spike | Tests | Planted faults found |
|---|---:|---:|
| SP-003 | 135 | 40 of 40 |
| SP-004 | 47 | 12 of 12 |
| SP-005 | 90 | 15 of 15 |
| SP-009, both browsers | 56 | 21 of 21 |

All tests pass on macOS and, with SP-002 and SP-008, on Linux in [CI run 53260415039](https://github.com/kernovale/identity-module/actions/runs/53260415039), commit `66ae339`. The audit found no known vulnerability. The faults were planted on macOS.

## Decisions
| # | Question | Accepted |
|---|---|---|
| B1 | Which 20 devices does an account keep? A1 says "the newest". Taken as "last created", 20 logins elsewhere push out a device that is used every day | The 20 **last used**. The spike does this, by expiry |
| B2 | Keep the fixed 100 ms from A8 for login and registration? It was accepted without a measurement | Yes. The slowest of 18 parallel logins for one account took 14 ms on a quiet machine and 55 ms on a busy one. With 40 at once the busy machine passed 100 ms. Hosts with many replicas or a slow database need a larger value, so M3.2 should make it a setting with 100 ms as the least value |
| B3 | Keep `SameSite=Strict` for the cookie of the BFF? A link in an email then opens a page that shows the user as signed out until the next request, if the server renders it | Yes, keep it and document it for Hosts. `Lax` would be weaker and is not needed for pages that load data by script |

## What the spikes do not show
- They are not the product: SQL through `pg` instead of Prisma, a small HTTPS server instead of NestJS. M3.2 to M3.5 repeat the important tests with the real packages.
- A lost `COMMIT` reply with `retrySafe`, and repeats of a login after a deadlock, are open until M3.2 and M3.3.
- Timing was measured on a Mac, in a Linux container and on a CI runner, always with a local database. Small differences stay possible, and database work above 100 ms is visible.
- `BROWSER_COOKIE` with page and API on two hosts needs a public domain ending. With `.test`, `.internal`, `.local` and `.lan`, WebKit on Linux stored no cookie of the API. M3.4 documents this for Hosts.
- Safari and Firefox were not tested. WebKit of Playwright is close to Safari, but not the same.

## Handoff to Codex, after M3.4
A browser client must refresh in one tab at a time (`navigator.locks`), must not refresh and log out at once, and must sign in again after an unclear refresh. Otherwise strict reuse detection ends the session.

## Independent review
A separate sub-agent that did not write the code reviewed it in three rounds, without changing anything.

| Round | Commit | Findings | Result |
|---|---|---|---|
| 1 | `4b1eaa2` | 2 P1, 6 P2, 11 P3 | P1 and P2 corrected, except the device rule (B1) |
| 2 | `0b7cbb7` | 1 P1, 2 P2, 6 P3 | Corrected |
| 3 | `66ae339` | 4 P3, mostly wording | Corrected, not reviewed again |

The two most important: tests missed a refresh that keeps an idle session alive and a similar origin that passes the CSRF check. The code was right in both cases. The reviewer is the same kind of model as the author, so both can miss the same thing.

**One mistake in the history:** commit `1ac59fc` contains copies of SP-009 with planted faults, removed in `a840e2c`. They hold no secrets and never ran in CI. A squash merge would drop them from `main`.

## After acceptance
M3.2: password login, lockout, familiar devices and the migration, with a draft pull request.
