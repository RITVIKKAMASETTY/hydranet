# Detector benchmark (2026-12-24)

Detection quality, time to isolation, and memory of the detector in
`core/detection`. The default model uses training seed 7. Seeds 8 and 9 show how
much training varies.

## Detection quality

- **Attacks:** 51 runs of 17 public tests (Atomic Red Team, Falco
  event-generator), recorded in the lab's backend Pod. Each is replayed in a fresh
  Pod after normal traffic.
- **Normal:** 7,382 events not used for training: 15 minutes of live backend traffic
  and the lab's test split. They are cut into 713 stretches as long as the attack
  runs, 10 events at the median.

An attack run or stretch counts as flagged if any of its events alerts (or
isolates).

| Decision | Seed | Precision | Recall | F1 | Accuracy | TP | FN | FP | TN |
|---|---|---|---|---|---|---|---|---|---|
| Alert | 7 | 85.0% | 100% | 91.9% | 98.8% | 51 | 0 | 9 | 704 |
| | 8 | 85.0% | 100% | 91.9% | 98.8% | 51 | 0 | 9 | 704 |
| | 9 | 83.6% | 100% | 91.1% | 98.7% | 51 | 0 | 10 | 703 |
| Isolate | 7 | 100% | 74.5% | 85.4% | 98.3% | 38 | 13 | 0 | 713 |
| | 8 | 100% | 80.4% | 89.1% | 98.7% | 41 | 10 | 0 | 713 |
| | 9 | 100% | 74.5% | 85.4% | 98.3% | 38 | 13 | 0 | 713 |

- **Precision and accuracy depend on the mix**, here 51 attacks to 713 normal
  stretches. Attacks are far rarer in production, so alert precision will be lower
  there. The rate that carries over is 1.3–1.4% of normal stretches with an alert
  (0.12–0.16% of events).
- **These attacks guided some settings** (decay, event cap, single-event alert), so
  recall on new attacks may be lower.

## Time to isolation

From the start of the attack run to the event that triggers the decision.

| | Seed | Mean | Median | p95 | Slowest |
|---|---|---|---|---|---|
| Isolation triggered | 7 | 170 ms | 17 ms | 808 ms | 1.68 s |
| | 8 | 148 ms | 10 ms | 745 ms | 1.68 s |
| | 9 | 189 ms | 17 ms | 1,024 ms | 2.02 s |
| First alert | 7, 8, 9 | 105 ms | 9 ms | 415 ms | 0.69 s |

- Only runs that reach isolation count in the first three rows (38, 41 and 38).
- The time is spent waiting for the attack's next step, not computing. The engine
  needs 0.02 ms per event (mean and median 0.02 ms, p95 0.02 ms, M-series laptop).
- **Not included:** the delay until Tetragon delivers an event to the agent, and the
  time Cilium takes to apply the isolation. Both need a live run.

## Slow attacks in busy Pods

The 51 attack runs again, with their events spread out and recorded normal backend
events in between. Seeds 7 / 8 / 9, runs isolated of 51:

| Attack event every | Normal events/s | Decay 0.1 per event | Also at most 1 per second |
|---|---|---|---|
| 5 s | 2 | 40 / 41 / 40 | 40 / 41 / 40 |
| 30 s | 0.5 | 40 / 40 / 40 | 40 / 40 / 40 |
| 1 s | 20 | 40 / 40 / 39 | 41 / 41 / 41 |
| 5 s | 20 | 2 / 3 / 2 | 36 / 36 / 36 |
| 10 s | 20 | 0 / 0 / 0 | 3 / 5 / 4 |
| 30 s | 10 | 0 / 0 / 0 | 0 / 0 / 0 |

- The limit per second is what the detector uses. It changes none of the detection
  or time results above, and isolates no normal Pod.
- The spacing is synthetic, and the limit was chosen on these runs.
- Exponential decay over time was also tried, with half-lives from 10 s to 30 min.
  With a half-life of 60 s, only 0 / 22 / 26 runs isolate as recorded: benign bursts
  add up before time can lower them, which raises the threshold. With 10 s, 37 / 41 / 41 isolate as recorded but none with one
  attack event every 30 s.

## Highest severity of normal Pods

Over the 116 training and validation Pods that set the thresholds:

| Seed | Median | 90% | 99% | Highest | Isolation threshold |
|---|---|---|---|---|---|
| 7 | 1.0 | 10.8 | 18.6 | 18.8 | 23.5 |
| 8 | 1.9 | 9.1 | 12.2 | 18.1 | 22.6 |
| 9 | 1.3 | 10.7 | 14.3 | 19.1 | 23.9 |

Longer streams do not reach a higher severity (rank correlation 0.06 to 0.12 before
the limit per second). `policy.json` lists these numbers and the highest per
workload under `calibration.benign_severity`.

## Memory

![Detector memory by number of Pods](memory-per-pod.png)

| Active Pods | 0 | 10 | 50 | 110 | 250 | 500 | 1,000 |
|---|---|---|---|---|---|---|---|
| Normal traffic (MiB) | 0.3 | 0.4 | 1.1 | 2.0 | 4.0 | 7.7 | 15.2 |
| Heavy traffic (MiB) | 0.3 | 0.6 | 2.4 | 4.9 | 10.1 | 19.9 | 39.6 |

- The model's weights are shared by all Pods and take 0.3 MiB. Each Pod adds about
  15 KiB with normal traffic and 40 KiB with heavy traffic.
- Every Pod gets the same recorded backend traffic at the same time. "Heavy" also
  contains all the attack runs.
- This is the live Go heap of the detector, the highest of 20 measurements after a
  garbage collection. The process needs more: Go lets the heap grow to about twice
  the live size, and the rest of the agent is not included. The DaemonSet's limit is
  256 MiB.
- A Pod without events for ten minutes frees its memory. Only its runtime and start
  time are kept, for at most 4096 Pods, because the rules need them when it wakes up.

## Results by test (seed 7)

Times are medians from the start of the run.

| Test | Detected | Isolated | First alert | Isolation triggered |
|---|---|---|---|---|
| T1033#2 System Owner/User Discovery | 3 of 3 | 3 of 3 | 0.005 s | 0.014 s |
| T1082#3 List OS Information | 3 of 3 | 3 of 3 | 0.004 s | 0.010 s |
| T1083#4 Nix File and Directory Discovery 2 | 3 of 3 | 3 of 3 | 0.004 s | 0.010 s |
| T1087.001#1 Enumerate all accounts (Local) | 3 of 3 | 3 of 3 | 0.005 s | 0.011 s |
| T1087.001#3 View accounts with UID 0 | 3 of 3 | 3 of 3 | 0.005 s | 0.010 s |
| T1552.001#25 Search for Git Credential Files | 3 of 3 | 3 of 3 | 0.005 s | 0.099 s |
| T1552.001#26 Find .env Files Containing Application Credentials | 3 of 3 | 3 of 3 | 0.003 s | 0.012 s |
| T1552.003#1 Search Through Bash History | 3 of 3 | 3 of 3 | 0.004 s | 0.009 s |
| T1552.004#2 Discover Private SSH Keys | 3 of 3 | 3 of 3 | 0.008 s | 0.094 s |
| CreateSymlinkOverSensitiveFiles | 3 of 3 | 0 of 3 | 0.144 s | – |
| ExecutionFromDevShm | 3 of 3 | 0 of 3 | 0.153 s | – |
| FilelessExecutionViaMemfdCreate | 3 of 3 | 3 of 3 | 0.509 s | 1.169 s |
| FindAwsCredentials | 3 of 3 | 0 of 3 | 0.146 s | – |
| PtraceAntiDebugAttempt | 3 of 3 | 2 of 3 | 0.158 s | 0.152 s |
| PtraceAttachedToProcess | 3 of 3 | 3 of 3 | 0.150 s | 0.150 s |
| RunShellUntrusted | 3 of 3 | 3 of 3 | 0.158 s | 0.320 s |
| SearchPrivateKeysOrPasswords | 3 of 3 | 0 of 3 | 0.218 s | – |
