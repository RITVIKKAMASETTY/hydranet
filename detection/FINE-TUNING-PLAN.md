# Fine-tuning the detector for an application

Status: works for one application at a time, run by hand. Tested with WordPress and
MariaDB (2026-12-25).

## Why

The base model only knows the lab application. On normal WordPress traffic it
alerts on 66% of the events, nearly all while WordPress copies its own files at start-up.

Every application produces its own normal traffic, so no attack data is needed.

## How

1. **Record normal traffic** with the agent in observe mode and `EXPORT_DIR` set.
   Record several separate runs with restarts, backups and admin sessions. Four
   training runs and two validation runs of 4 minutes were enough for WordPress;
   one training run was not.
2. **Check the recording.** Whatever is in it becomes normal, an attack included.
3. **Fine-tune:**

   ```bash
   cd detection
   ./finetune.sh wordpress ../lab/apps/wordpress/runs/*
   ```

   This starts from the base model in `model/artifacts/lab` and sets all limits from
   the application's own normal traffic. `SPLITS=<file>` chooses which runs are for
   training, validation and test.
4. **Deploy** the result for the application's namespace (see
   `core/detection/README.md`). Other namespaces keep the base model.
5. **Observe first**, then enforce. Fine-tune again when a release changes what the
   application does.

A run needs `runlog.jsonl` and `manifest.json`, as written by `lab/traffic` and
`lab/apps/wordpress`.

## What fine-tuning needed

- **New event types get their own token.** They used to be one "unknown" token.
  Fine-tuning then taught the model that unknown events are normal, those of an
  attack included.
- **Longer training.** One application gives only a few steps per epoch.
- **Pods are told apart by UID in training**, as in the agent. A restarted
  `mariadb-0` was read as one Pod with its predecessor, which raised the isolation
  limit from about 30 to 51.
- **Two normal PHP actions are not rule hits:** the shell that PHP starts to run
  `sendmail` (only that exact command), and `memfd_create` by PHP itself in the first
  minute, for the lock of its opcode cache.

## Results on WordPress

Four training runs, two validation runs and two test runs (12,868 normal events, 7
Pods). Attacks: 62 runs of public tests (Atomic Red Team, Falco event-generator) in
the WordPress Pod. 34 are tests we had used before on the lab application, 28 are
new. Each is scored in a fresh Pod after normal traffic. Training seeds 7 / 8 / 9:

| Model | Normal events with an alert | Known tests isolated (34) | New tests isolated (28) | Attacks that alert (62) |
|---|---|---|---|---|
| Base | 66.7 / 66.3 / 65.9% | 23 / 25 / 18 | 23 / 23 / 20 | 62 / 61 / 61 |
| Base, only new limits | 0.02 / 0.02 / 0.05% | 4 / 0 / 4 | 2 / 0 / 4 | 56 / 56 / 56 |
| **Fine-tuned** | 0.13 / 0.20 / 0.16% | 23 / 27 / 23 | 21 / 28 / 25 | 62 / 62 / 62 |
| Trained from scratch | 0.13 / 0.19 / 0.16% | 23 / 27 / 27 | 22 / 28 / 28 | 62 / 62 / 62 |
| Fine-tuned, one training run | 0.03 / 0.11 / 0.04% | 0 / 0 / 0 | 0 / 3 / 2 | 62 / 62 / 62 |

No model isolated a normal Pod.

- **New limits alone are not enough.** The base model is so surprised by normal
  WordPress events that its limits hide the attacks.
- **Starting from the base model did not beat training from scratch** here. The gain
  comes from the application's own data. The base model is still needed for
  namespaces without their own model.
- **One training run is not enough.** The isolation limit rises to about 130, and
  almost nothing is isolated.

Live in minikube (seed 7, observe mode, 4 minutes of new normal use): 2 alerts in
5,951 WordPress events (0.03%) and no isolate decision. A harmless program run from
`/tmp` in a temporary Pod reached the isolate decision 1 ms after its first start.
The agent used 55 MB with both models.

Go and Python made the same decisions on all 11,430 events of a test run.

## Isolation limit

The limit is 1.25 times the highest severity of any normal Pod, so one Pod can set
it. Using a quantile of the Pods instead (seeds 7 / 8 / 9):

| Highest severity taken from | Limit | Attacks isolated (62) | Normal test Pods above the limit (7) |
|---|---|---|---|
| The highest Pod (used) | 31.0 / 23.5 / 20.9 | 44 / 55 / 48 | 1 / 1 / 1 |
| 95% quantile | 30.6 / 20.2 / 18.5 | 44 / 55 / 53 | 1 / 1 / 1 |
| 90% quantile | 22.4 / 18.1 / 18.4 | 53 / 55 / 53 | 2 / 1 / 1 |
| 80% quantile | 17.6 / 12.0 / 14.9 | 55 / 56 / 56 | 2 / 5 / 3 |

Normal Pods above the limit are not isolated, because they hit no rule. A single
rule hit would isolate them, so the highest Pod stays the default.

## Known limits

- **One application, two test runs (17 Pod-minutes).** Other applications may need more
  runs, or changes to the rules.
- **False alerts are still above the 0.1% target** in the test runs. About three in
  four come from commands started from outside the application, such as `kubectl
  exec`. The others include Apache stopping and PHP sending mail.
- **Web shells in PHP files are not seen as code changes.** The Tetragon policy
  records writes to `.py`, `.js` and `.html` files, but not `.php`.
- **The rules know Python, nginx, Node.js and PHP.** In another runtime a shell
  started by the application is only unusual, not a rule hit, so it cannot isolate.

## Next

1. A third application, preferably not PHP.
2. Record `.php` writes in the Tetragon policy.
3. Refit when behaviour drifts, for example after a release.
