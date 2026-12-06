# STATUS — C04R.4 remediation candidate (NOT ACCEPTED)

## Current revision and product state

C01–C03 merged. C04 implementation baseline: `2516cf54e96e4dccbaa4d8e0e700398acd165f81` ([PR #2](https://github.com/apathoid/vpn-route/pull/2), Repository Organization & CI Architecture). C04 branch: `feature/check-dashboard`. C04.0–C04.13 implementation candidate committed; independent review and complete final evidence pending. See [active plan](IMPLEMENTATION_PLAN.md) and [detailed C04 plan](C04_CHECK_DASHBOARD_AND_PERSISTENT_RESULTS.md). Check presentation, persistence, offline list, cancellation integration and CLI packaging are implemented in the branch. Do not claim C04 acceptance or transfer historical PASS to a new SHA.

## Engineering evidence

Observed on merge baseline: [Static checks 47652576618](https://github.com/apathoid/vpn-route/actions/runs/47652576618), [Regression 47652576558](https://github.com/apathoid/vpn-route/actions/runs/47652576558), [Distribution 47652576550](https://github.com/apathoid/vpn-route/actions/runs/47652576550) all SUCCESS (workflow conclusions checked; exact job counts not reverified here). Planning commit CI is separate. No local execution or native tests performed by planner.

Previous C03 review checkpoint evidence preserved in [implementation record](C03_IMPLEMENTATION_RECORD.md) and [exact prior STATUS](https://github.com/apathoid/vpn-route/blob/2516cf54e96e4dccbaa4d8e0e700398acd165f81/docs/roadmap/STATUS.md). [STATUS history](STATUS_HISTORY.md) and [history](HISTORY.md) retained.

Implementation evidence: [Regression](https://github.com/apathoid/vpn-route/actions/runs/47656033620) and [Static checks](https://github.com/apathoid/vpn-route/actions/runs/47656033659) succeeded on `133206c70b0f1655b10b3fe31df179a9ced699bd`, including new state and actual rootless PTY fixtures. Subsequent evidence on `5f6fd2015cdeb8ea519e5a1ecf4c0930a6b14c25`: [Static](https://github.com/apathoid/vpn-route/actions/runs/47656610170) and [Regression](https://github.com/apathoid/vpn-route/actions/runs/47656610207) succeeded, 285/285 tests in 36.964 s. Baseline 270/270 in 33.265 s; all 270 baseline test IDs retained, 15 added. [Actual SVG/text captures and timing JSON](https://github.com/apathoid/vpn-route/actions/runs/47656610207/artifacts/15990826787) contain 30 files. Same-run synthetic WireGuard catalog, mocked network (milliseconds): at 420 profiles legacy TSV baseline/candidate 39.825/40.661, check 70.316/648.480 (no-save 119.099); at 1200 TSV 111.950/115.476, check 197.273/1898.306 (no-save 394.992). Added persistence costs about 1.25 ms/profile at 1200 relative to no-save in this single run. Not a real VPN latency benchmark. Distribution was not yet complete when the visual alignment corrections were committed at `908b448a0ac92fb8ea1cd32b46c889e3332e52a3`. Do not transfer PASS or visual captures to later SHAs. Latest CI and regenerated captures must be checked separately. Actual native VPN tests have not been performed.

## Open obligations and limits

Real NixOS/native VPN connectivity and egress, WireGuard/AWG/sing-box including REALITY, composite routing/DNS/DoH, real TTY/GUI, firewall failure and cleanup, actual privileges/independent security audit remain UNVERIFIED or PARTIAL in applicable scope (A09–A14, A25–A27, A30). Native AWG teardown timing/cause remains unverified. Rootless fixtures and packaged schema checks are not native tunnel acceptance. Preserve prior R01–R59 evidence and obligations. Branch-protection read previously unavailable; do not modify protection.

## C04 delivery evidence boundaries

- E01–E15: actual Rich renderers, 5 terminal sizes, single/group/compact/plain/final and error/no-save captures, actual foreground Ctrl+C/TERM/resize tests with rootless synthetic guardian. Final visual alignment changes require fresh captures and independent comparison. Extreme terminals, all monochrome/ASCII cases and every fault phase are not exhaustively demonstrated.
- E16–E25: rootless SQLite and cancellation tests including first-writer races, overlapping/disjoint keys, atomic reset, permissions, corrupt storage, no-save and write failure. No native cancellation/security claim.
- E26–E36: rootless freshness, offline filters, legacy TSV, existing subscription/composite snapshots and completion regressions. Independent review of all VPN/ICMP/composite freshness and selection edge cases remains open.
- E37–E40: original three CI workflows retained; Rich packaged only for unprivileged CLI; actual comparative benchmark and render captures exist. Mixed/composite benchmark and render-refresh cost measurement not yet evidenced; complete exact-HEAD Distribution and independent criterion-by-criterion verification remain outstanding. C04 is not accepted.

## C04R.1 observed evidence and remaining obligations

Remediation baseline `15afaf964fb68f932801ee2d2b2103cb221384f2`: [Static](https://github.com/apathoid/vpn-route/actions/runs/47657004120), [Regression](https://github.com/apathoid/vpn-route/actions/runs/47657004051), [Distribution](https://github.com/apathoid/vpn-route/actions/runs/47657004210) all SUCCESS; 285/285 in 36.822 s. Review P1.1–P1.3, P2.1–P2.14 and P3.1–P3.2 addressed by localized implementation and expanded fixtures; P3.3 intentionally retained (reuse small existing safe path helper).

Observed on `cfc933d847fab72e118db1c400551b258f9dd6b6`: [Static](https://github.com/apathoid/vpn-route/actions/runs/47659579248), [Regression](https://github.com/apathoid/vpn-route/actions/runs/47659579191), [Distribution](https://github.com/apathoid/vpn-route/actions/runs/47659579225) all SUCCESS. 299/299 in 36.290 s; all 285 baseline test IDs retained, 14 new. [Actual SVG/text and benchmark JSON](https://github.com/apathoid/vpn-route/actions/runs/47659579191/artifacts/15991004837). Benchmark original C04 implementation baseline vs candidate, medians of 3 in same runner (ms):

| Workload | TSV baseline/candidate | Check baseline/no-save/persistent |
|---|---:|---:|
| Manual 420 | 17.950 / 18.079 | 33.939 / 61.955 / 630.402 |
| Manual 1200 | 52.193 / 51.626 | 96.978 / 170.496 / 1852.966 |
| Managed 420 | 15.942 / 16.422 | 21.265 / 45.680 / 587.432 |
| Managed 1200 | 45.427 / 45.966 | 58.235 / 129.034 / 1551.297 |
| Mixed 420 | 17.286 / 17.870 | 27.004 / 55.899 / 512.470 |
| Mixed 1200 | 47.628 / 53.008 | 75.336 / 160.320 / 1577.018 |
| Composite 120 (60 routes) | 4.497 / 5.080 | 9.873 / 20.055 / 175.668 |

Frame medians (30 draws): 420 = 2.966 ms, 1200 = 3.001 ms. Real subscription state generated locally from synthetic URI feed; fetch/native validation/network mocked. Per-result commit adds about 1.2–1.4 ms/profile at 1200 relative to no-save; no change to SQLite journal or caching warranted by these results alone. This is not a native VPN latency benchmark.

Subsequent code adds repeated-signal handling and explicit critical notices across owned logs, and tests for actual isolated guardian startup/teardown FIFO, signal during commit, fresh-process no-save import bypass. Initial fixture failure was caused by the second signal arriving after check returned; barrier corrected at `ca3934486e576de70e4dbef002891d59afd7341c`. Subsequent CI must verify these changes; no transfer of PASS from cfc933d8.

C04R1-E01–E05, E06–E08, E10–E17, E18, E21–E22, E24: supported by implementation and regression/benchmark on cfc933d8; inspect exact current HEAD and independently review edge cases. E09/E19/E20/E25/E26 require latest CI, with lifecycle matrix additional coverage above. E23 requires latest exact-HEAD captures and independent visual approval. Remaining limits: exhaustive phase races and all snapshot/backend variations not claimed; rootless fixtures are not real VPN/privileged security acceptance. Local clone unavailable (DNS), Nix unavailable locally; CI used instead.

## C04R.2 implementation and evidence

Remediation baseline `04d5196320f19eceba8d5bf5c29656a3ee5df911`: [Static](https://github.com/apathoid/vpn-route/actions/runs/47660344957), [Regression](https://github.com/apathoid/vpn-route/actions/runs/47660345031), [Distribution](https://github.com/apathoid/vpn-route/actions/runs/47660344858) all SUCCESS. 303/303 in 39.673 s; [baseline artifacts](https://github.com/apathoid/vpn-route/actions/runs/47660345031/artifacts/15991499104).

Pre-fix reproduction `daa83bf3ec4a424b3438c3f7abd784364d01fb62` ([Regression 47663046187](https://github.com/apathoid/vpn-route/actions/runs/47663046187)): 309 tests, 8 failures and 7 errors, including URL abbreviation/ICMP conflict, invalid UTF-8 discovery, Rich 14.2.0 strict ASCII ellipsis, truncated distinct group names, and cancellation immediately after registry publication. Natural deep-array fixture did not raise RecursionError on this runner; deterministic parser fault injection verifies the expected error boundary in the candidate. No claim of pre-fix reproduction of an unobserved exception.

Implementation on `a9e146c618cdcc58c136e7458d768e9787b6d51e`: [Static](https://github.com/apathoid/vpn-route/actions/runs/47664102306) and [Regression](https://github.com/apathoid/vpn-route/actions/runs/47664102368) SUCCESS; 322/322 in 40.700 s. [Actual captures](https://github.com/apathoid/vpn-route/actions/runs/47664102368/artifacts/15994156240). Additional standalone ICMP, symlink and unexpected classification-error regressions added subsequently. Final evidence must be verified on the exact candidate revision. This is not independent acceptance.

C04R.2 implementation decisions: use existing catalog tuple with None kind for unavailable entries; preserve logical names and collision behavior. No eager backend validation of all files. A finalized failure with unconfirmed kind cannot fit the old completed-row constraint; schema v2 changes that constraint only (same columns), with v1 read-only compatibility and transactional migration retaining rows/reset tokens. Registry publication uses atomic same-directory no-clobber link and one inode-owned cleanup boundary; the existing cancellation deferral protects short ownership transitions. Rich uses encoding-safe overflow and existing layout primitives, no custom layout engine. Explicit comparison directive remains for requested push-based comparisons.

### C04R.2 verified implementation checkpoint

Exact verified revision `1355b75933673c8e515c37fb9f11f14383264a43`: [Static checks](https://github.com/apathoid/vpn-route/actions/runs/47664477459), [Regression](https://github.com/apathoid/vpn-route/actions/runs/47664477353), [Distribution](https://github.com/apathoid/vpn-route/actions/runs/47664477412) all SUCCESS. Regression 325/325 in 36.328 s; journal comparison confirms all 303 remediation-baseline test IDs retained, 22 new, none removed. [Exact revision SVG/TXT and benchmark JSON](https://github.com/apathoid/vpn-route/actions/runs/47664477353/artifacts/15993729492), 70 files, archive SHA-256 `5ed33340177313af0ae31769addc31979514ca9bd2922592380c8fcca8f3a6b8`. Reviewed text captures for six added scenarios: check-verbose (actual CLI, synthetic native output), long/compact ASCII dashboard, tiny final save errors, long nested list and summary. Strict ASCII encoder, actual rootless PTY final/cursor fixture and Nix Distribution passed. Independent visual review remains separate.

Same-run comparison against remediation baseline `04d5196320f19eceba8d5bf5c29656a3ee5df911` (median of three, ms):

| Workload | Discovery baseline/candidate | Legacy TSV baseline/candidate | Filtered list baseline/candidate |
|---|---:|---:|---:|
| Manual 420 | 17.084 / 19.058 | 17.528 / 20.051 | 24.873 / 26.272 |
| Manual 1200 | 48.119 / 49.895 | 49.224 / 51.047 | 74.557 / 84.864 |
| Managed 420 | 19.895 / 19.845 | 20.341 / 20.157 | 23.504 / 23.353 |
| Managed 1200 | 56.246 / 55.846 | 56.884 / 57.085 | 65.250 / 64.632 |
| Mixed 420 | 18.598 / 18.098 | 18.913 / 18.120 | 24.409 / 22.850 |
| Mixed 1200 | 52.623 / 50.399 | 53.685 / 50.797 | 71.664 / 75.210 |
| Composite 120 | 4.792 / 4.930 | 5.177 / 5.240 | 8.564 / 8.982 |

Dashboard median 30 draws: 420 = 3.498 / 3.514 ms, 1200 = 3.498 / 3.520 ms. Manual 420 legacy TSV +2.523 ms (+14.4%); manual 1200 filtered list +10.307 ms (+13.8%), consistent with additional bounded capture/classification verification; attribution is not independently profiled. Other large workloads near baseline. No material absolute regression demonstrated; no new cache or storage optimization introduced. Synthetic data, network mocked, not native VPN timing.

C04R2-E01–E15 and E18–E19: implementation and rootless regressions support scoped requirements; E16: actual six requested captures included; E17: comparative benchmark above; E20: exact checkpoint evidence above. No automatic acceptance: independent review of C04/C04R.1/C04R.2 and visual agreement remains open. This documentation-only follow-up records the verified implementation SHA, not a transfer of PASS to its own SHA. Local clone unavailable (DNS), Nix checks executed in CI. Native privileged VPN/packet-level acceptance remains unverified.

## C04R.3 implementation and evidence

Exact R3 implementation baseline `836a1c8dc58eca18a56eed889bbd9186c250b1d4`: [Static](https://github.com/apathoid/vpn-route/actions/runs/47664911568), [Regression](https://github.com/apathoid/vpn-route/actions/runs/47664911487), [Distribution](https://github.com/apathoid/vpn-route/actions/runs/47664911533) all SUCCESS. 325/325 in 40.567 s, 325 distinct IDs; [baseline captures](https://github.com/apathoid/vpn-route/actions/runs/47664911487/artifacts/15994003183) reviewed. Baseline matches starting branch. Previous R2 results retained as historical exact-SHA evidence.

Intermediate candidate `c1816fca5c02574fcbc3c65b600f0de4552192e9`: [Static](https://github.com/apathoid/vpn-route/actions/runs/47667856737) and [Regression](https://github.com/apathoid/vpn-route/actions/runs/47667856766) SUCCESS; 340/340 in 46.563 s. [Actual captures](https://github.com/apathoid/vpn-route/actions/runs/47667856766/artifacts/15995033675). Prior [visual checkpoint](https://github.com/apathoid/vpn-route/actions/runs/47667651238/artifacts/15995089155) inspected: running 144/420, completed 356 PASS/64 FAIL with the specified last ten and +346/+54, interrupted 276 Unchecked, 320-column terminal capped at 160 cells, strict ASCII and grouped list. Further help completion and PTY assertions after intermediate SHA must be verified separately.

R3 changes restricted to CLI options/completion, Rich presentation and evidence. Geometry uses Rich Padding/Constrain with current terminal dimensions; bounded recent outcomes from existing Snapshot/deques, frozen elapsed, no store read. No changes to SQLite schema or state access, snapshot/cancellation/lifecycle, backend/privileged code, machine output or CI workflows. Actual PTY and rootless fixtures are not packet-level or real-provider evidence. No local Nix environment; use existing Distribution CI. Exact candidate comparison and independent visual approval required.

### C04R.3 verified implementation checkpoint

Exact verified implementation revision `6c6c3d55103971393d16b5ff21d2b2e0c93fd6b6`: [Static checks](https://github.com/apathoid/vpn-route/actions/runs/47668289258), [Regression](https://github.com/apathoid/vpn-route/actions/runs/47668289223), [Distribution](https://github.com/apathoid/vpn-route/actions/runs/47668289265) all SUCCESS. Regression 340/340 in 42.249 s; exact ID comparison with baseline confirms 325 retained, 15 new, none removed. First Distribution attempt ([job](https://github.com/apathoid/vpn-route/actions/runs/47668289265/job/146141249913)) failed on the unchanged stopped-child fixture's 12 s timeout. Retry on the same SHA ([job](https://github.com/apathoid/vpn-route/actions/runs/47668289265/job/146142285374)) succeeded: 340/340 Nix tests in 97.225 s, all locked flake checks, package build, installed CLI help and lock integrity. No runtime or test changes between attempts; exact cause of the first timeout not established.

[Exact implementation UI and benchmark artifact](https://github.com/apathoid/vpn-route/actions/runs/47668289223/artifacts/15994798939), 108 files, SHA-256 `371778e33f421babca451fac7aa3110aedfc7bd5f86609d23638ab9fd88fcf03`. All 18 named R3 visual scenarios present (SVG/TXT pairs), plus retained captures and two JSON benchmark records. Inspected running, completed, interrupted, ASCII, compact, no-save, save errors, supersession, ICMP and wide/list captures. Completed at 30x8 retains one result in each outcome category and exact +355/+63 hidden counts; standard 120x30 has all ten in each, +346/+54; 320-column wide completed and 240-column list do not exceed 160 cells. Actual PTY fixtures passed four resize paths with varying heights, strict ASCII/monochrome, normal completion and cancellation; cursor restoration and absence of second plain final verified. These are rootless fixtures with synthetic outcomes, not packet-level VPN evidence. Independent visual review remains separate.

Same-run benchmark against `836a1c8dc58eca18a56eed889bbd9186c250b1d4` (ms, three medians for catalog operations, 30 draws for frames):

| Operation | Baseline | R3 |
|---|---:|---:|
| TSV manual 1200 | 62.320 | 65.347 |
| TSV managed 1200 | 45.590 | 46.183 |
| TSV mixed 1200 | 58.323 | 55.151 |
| Interactive table manual 1200 | 317.147 | 290.365 |
| Interactive table managed 1200 | 276.026 | 278.216 |
| Interactive table mixed 1200 | 298.875 | 306.586 |
| Interactive summary manual 1200 | 103.384 | 68.266 |
| Interactive summary managed 1200 | 60.267 | 72.947 |
| Interactive summary mixed 1200 | 92.962 | 81.184 |
| Running 420 at 120x30 | 2.898 | 2.895 |
| Running 1200 at 120x30 | 2.894 | 2.878 |
| Running 420 at 240x50 | 2.979 | 2.926 |
| Running 1200 at 240x50 | 2.866 | 2.927 |
| Running 420 at 320x60 | 2.993 | 2.940 |
| Running 1200 at 320x60 | 2.961 | 2.911 |
| Completed 420 at 120x30 | 0.557 | 2.187 |
| Completed 1200 at 120x30 | 0.558 | 2.189 |

Running frame cost remains effectively constant. Completed now renders full previews, adding about 1.63 ms, independent of total profile count. Single-run outliers: redirected composite-120 summary 12.522→23.626 ms; filtered 11.864→20.047 ms. No separate profiling/repetition establishes their cause; corresponding interactive summary 13.394→12.169 ms. Full benchmark includes every workload; synthetic rootless timing, not native VPN latency.

C04R3-E01–E24: scoped implementation and regression evidence at the exact checkpoint above; E25: actual captures and comparison; E26: exact checkpoint CI and all baseline IDs verified, documentation updated. This documentation-only follow-up records the prior verified SHA and does not transfer PASS to its own SHA. No independent acceptance claimed. Native privileged and real-provider obligations unchanged.

## C04R.4 implementation and pre-fix evidence

Remediation baseline `e654d29d27cdd421dd1c8a52020f72a7e4e00aec`: [Static](https://github.com/apathoid/vpn-route/actions/runs/47669088979), [Regression](https://github.com/apathoid/vpn-route/actions/runs/47669088999), [Distribution](https://github.com/apathoid/vpn-route/actions/runs/47669089046) SUCCESS. 340/340 in 46.201 s, 340 distinct test IDs. [Baseline captures](https://github.com/apathoid/vpn-route/actions/runs/47669088999/artifacts/15994979307). Actual starting HEAD matched.

Pre-fix test-only revision `b627a65e3df10733f2d6c2959524d87ebe07599f`: [Regression 47674098021](https://github.com/apathoid/vpn-route/actions/runs/47674098021), 351 tests in 47.608 s, 26 failures / 8 errors. Reproduced list/dict routing.default TypeError, list/dict proxy type TypeError, malformed WS headers list/null TypeError, deterministic strict JSON/deepcopy RecursionError, dumb PTY missing geometry, separate group headers despite fit, indistinguishable long previews, warning geometry and two frame geometry reads. Earlier fixture-only attempts lacked a bwrap/NSS environment dependency; corrected by isolating unrelated app argument construction and asserting actual compiler entry. Malformed JSON syntax, other default types and cancellation/internal exception propagation already behaved correctly before changes.

R4 addresses input types at existing compiler/validator boundaries, parser and deepcopy recursion only, no broad _check_vpn catch. The shared pure proxy contract adds type guards to prevent invalid objects reaching existing operations; no privilege or routing-policy change. TTY geometry independent of Live, long preview middle abbreviation, pair when both header strings fit, wrapped safe own warnings and one geometry per frame. No SQLite, snapshot, cancellation, runtime, machine format or CLI parser changes. No new workflow. Existing stopped-child timeout unchanged.

### C04R.4 verified implementation checkpoint

Exact implementation revision `ad14eb00e94f2cd364abf3989c643471742bf26a`: [Static checks](https://github.com/apathoid/vpn-route/actions/runs/47674651799), [Regression](https://github.com/apathoid/vpn-route/actions/runs/47674651364), [Distribution](https://github.com/apathoid/vpn-route/actions/runs/47674651462) all SUCCESS. Regression 354/354 in 50.926 s: all 340 baseline IDs retained, 14 new, none removed. Nix regression 354/354 in 88.306 s, all locked flake checks, package build, installed CLI help and lock integrity passed. The unchanged stopped-child fixture passed without timeout modification. Local clone unavailable (DNS), no local Nix; existing CI executed both scripts comprising scripts/check.sh. Rootless compiler/PTy fixtures do not constitute native acceptance.

[Exact implementation artifact](https://github.com/apathoid/vpn-route/actions/runs/47674651364/artifacts/15998690997): 114 files, SHA-256 `99ba135fbd99e744c390a23156f1ae8757f96ca865d7615059738f7970063c56`. All eight required R4 SVG/TXT pairs inspected: list-grouped, list-wide-240x50, list-nested-long-groups, list-dumb-terminal, check-dumb-terminal, dashboard-ascii-long-name, dashboard-completed-long-name and dashboard-completed-save-errors. Each text capture matches the earlier 354-test checkpoint byte-for-byte. Full group paths and stats retained; 240-column list/dumb output caps at 160 cells; distinct final/ASCII suffixes and correct hidden counts; full warning and footer. Actual PTY regressions verify strict ASCII, no Live control on dumb, explicit color handling and unchanged TSV. One geometry sample per frame, no cache or additional thread.

Same-run benchmark against `e654d29d27cdd421dd1c8a52020f72a7e4e00aec` (ms, catalog medians of 3 and frame medians of 30):

| Operation | Baseline | R4 |
|---|---:|---:|
| TSV manual 1200 | 94.929 | 95.092 |
| TSV managed 1200 | 60.345 | 60.914 |
| TSV mixed 1200 | 76.068 | 78.305 |
| Interactive table manual 1200 | 405.184 | 408.969 |
| Interactive table managed 1200 | 338.467 | 333.213 |
| Interactive table mixed 1200 | 372.627 | 343.330 |
| Interactive summary manual 1200 | 145.577 | 150.615 |
| Interactive summary managed 1200 | 75.203 | 75.391 |
| Interactive summary mixed 1200 | 109.091 | 84.777 |
| Running 420 at 120x30 | 3.723 | 3.695 |
| Running 1200 at 120x30 | 3.730 | 3.664 |
| Running 420 at 320x60 | 3.801 | 3.765 |
| Running 1200 at 320x60 | 3.766 | 3.747 |
| Completed 420 at 120x30 | 2.765 | 2.781 |
| Completed 1200 at 120x30 | 2.830 | 2.795 |

Running/final frame costs remain bounded and effectively constant in catalog size. Mixed 420 interactive table increased 128.901→141.136 ms (+9.5%, +12.235 ms); not separately profiled or replicated. No material sustained regression demonstrated by this synthetic comparison, no new optimization/cache introduced. Native timing not measured. All workloads and wide/final cases in JSON.

C04R4-E01–E15: scoped implementation, actual compiler and presentation regressions; E16: comparative benchmark (single-run variance as noted); E17: all baseline IDs and 14 new tests pass; E18: exact implementation CI, captures and updated documentation. This documentation-only follow-up records the prior tested SHA, not transfer of PASS to its own SHA. No independent acceptance or merge.

### C04R.4 final composite DNS validation fix

Remediation baseline `538871e0df4f319e88a220894fc770b581927bb4`: [Static](https://github.com/apathoid/vpn-route/actions/runs/47675086989), [Regression](https://github.com/apathoid/vpn-route/actions/runs/47675087043), [Distribution](https://github.com/apathoid/vpn-route/actions/runs/47675087005) SUCCESS; 354/354 in 43.097 s, 354 distinct test IDs. Starting branch matched baseline.

Final independent review reopened E03 for unhashable DNS rule roles. Test-only revision `9b527bb8127ce986742d6913ad1ead63ee85ba04`: [Regression 47681216702](https://github.com/apathoid/vpn-route/actions/runs/47681216702), 357 tests in 42.916 s, six subtest errors (list/dict roles at group, compiler, shared DNS contract boundaries). Adjacent shape regression passed; valid DNS policy remained valid. Fix the string type before membership in the existing common DNS contract, preserve the fixed ValueError reason and allow only the corresponding fixed diagnostics through the existing safe filter. No global catch, additional validator, schema or UI change.

Bounded audit of composite.py, composite_dns_contract.py and proxy_composite_contract.py: raw JSON object keys are strings; existing structure/type checks precede key-set operations, lookup and string methods on the composite compiler paths, except the now-corrected DNS role membership. Routing roles and proxy networks passed to the DNS contract are already validated by the compiler and native runtime callers. The standalone runtime-config log lookup is outside composite compilation and its malformed-shape AttributeError is already handled by the standalone privileged entrypoint. No additional escaping type errors found in the examined compiler paths; adjacent malformed nesting is exercised by the new regression. This is not a complete adversarial audit of the privileged executor. Existing cancellation/internal error propagation tests retained. Dynamic resize limitation in TERM=dumb left unchanged; no new visual or comparative performance matrix required.

#### Verified final C04R.4 DNS implementation

Exact implementation SHA `eeb55d1d7e9fc0f27b0d2c52e290bb477ad7483b`: [Static checks](https://github.com/apathoid/vpn-route/actions/runs/47681488643), [Regression](https://github.com/apathoid/vpn-route/actions/runs/47681488630), [Distribution](https://github.com/apathoid/vpn-route/actions/runs/47681488606) all SUCCESS. Regression 357/357 in 43.500 s; comparison of test IDs with baseline confirms all 354 retained, 3 new, none removed. All three new CompilerTests passed, including exact compiler/shared DNS reason, valid policy, captured FAIL and continued group execution. The unchanged cancellation/internal-error and stopped-child regressions passed. Nix regression 357/357 in 96.500 s; locked flake checks, package build, installed CLI help and lock integrity all passed. Local git clone/ls-remote unavailable (DNS resolution of github.com), so both components of scripts/check.sh executed separately in the existing CI workflows. No native privileged network test.

**C04R4-E03: implementation remediation verified (PASS)** on the exact implementation SHA by `test_c04r4.CompilerTests.test_invalid_dns_rule_via_group_continues`: all six invalid role values yield 4/4 checked, 3 PASS, 1 FAIL with exit 1, preserved captured digest, no native launch for invalid member, fixed diagnostic and no traceback. C04R4-F01–F08: implementation and evidence verified, with F04 a bounded audit rather than a comprehensive adversarial audit. No changes to existing UI, SQLite, fingerprint, cancellation, lifecycle, native backends, CI architecture or TERM=dumb resize. No new performance matrix. The separately supplied root runtime manifest is outside this compiler remediation; its earlier role membership check is unchanged and would reject malformed unhashable roles before network setup, potentially with a TypeError rather than a fixed diagnostic. This does not enter the normal compiler-generated manifest path. Native acceptance obligations remain unchanged.

This documentation-only follow-up records verified implementation evidence; CI results are specific to the implementation SHA above, not automatically transferred to the follow-up revision.

## Next action

Final independent acceptance of C04 including the verified E03 remediation. No merge until independent approval.
