# How to add the remaining attack classes (no hacking skill needed)

You will add three classes to the model: **secret_access**, **file_read_traversal**,
**reverse_shell_c2**. You do not write any attack yourself — you copy ready-made
test commands from **Atomic Red Team**, a free, public library of security tests
indexed by MITRE technique number. You run the test, write down a few facts, and
one script retrains the model.

Do this only on your own lab cluster. It is yours and this is for testing your
own detector, which is allowed.

---

## One-time setup (on your Mac, ~5 min)

```bash
# A folder with all the test definitions (YAML files, one per technique).
git clone https://github.com/redcanaryco/atomic-red-team.git ~/atomic-red-team
```

Each technique has a page here: https://atomicredteam.io/  (search the number).
The YAML for a technique is at:
`~/atomic-red-team/atomics/<TECHNIQUE>/<TECHNIQUE>.yaml`
Inside each test there is a plain **command:** block. That block is the attack —
written by the Atomic Red Team project, not by you.

The three techniques you need:

| Class you are adding | Technique number | What its tests do |
| --- | --- | --- |
| secret_access       | **T1552.001** | read credential/secret files |
| file_read_traversal | **T1083**     | list and read files around the filesystem |
| reverse_shell_c2    | **T1059.004** | open a shell that connects back out |

Open each YAML, read the Linux test `command:` blocks, and pick one or two short
ones per technique. You will paste those exact commands in step 2.

---

## For reverse_shell_c2 only: start a listener you own

A reverse shell needs something to connect *to*. On your Mac (or any host you own),
in its own terminal, run a plain listener on a spare port, e.g. port 4444:

```bash
nc -lvnp 4444
```

Use your Mac's reachable IP and that port when the Atomic test asks for them.
Close the listener (Ctrl-C) when you are done. Never point it at anything you
don't own.

---

## Step 1 — pick a pod and note the start time

```bash
# list lab pods; pick a backend or worker one
kubectl --context hydranet -n hydranet-lab get pods

# print the exact UTC time, then open a shell in the pod
date -u ; kubectl --context hydranet -n hydranet-lab exec -it <POD-NAME> -- sh
```

Write down: the **pod name** and the **UTC time** you just printed (start time).

## Step 2 — run the test commands from Atomic Red Team

Inside that pod shell, paste the `command:` block you copied from the technique's
YAML. Do one technique per shell session so the timing is clean. When finished:

```bash
exit
date -u     # write this down as the end time
```

Repeat Steps 1–2 for each of the three techniques. To get enough data, do each
one **3–4 times** in short sessions. Space them so some go to training, some to
val, some to test (the script lets you choose which).

## Step 3 — record what you did (copy two files)

Make a run folder and fill in two small files:

```bash
cd "hydranet/lab/attack"
mkdir -p runs/myrun-001
cp runs/<any-existing-run>/manifest.json runs/myrun-001/manifest.json
# edit manifest.json: set "run_id":"myrun-001" and the overall ts_start / ts_end
cp templates/your-runs.jsonl runs/myrun-001/runlog.jsonl
# edit runlog.jsonl: per line set pod, ts_start, ts_end, and paste the command
#   you ran into "commands". One line per technique session.
```

Times must be ISO-8601 UTC, e.g. `2026-12-12T07:15:30Z`.

## Step 4 — one command retrains the model

```bash
cd "hydranet/lab/attack"
./retrain_from_run.sh runs/myrun-001 train      # or val / test
```

It captures the telemetry, labels it by what you recorded, rebuilds the dataset,
retrains, and prints the new evaluation. Do a few runs across train/val/test so
every split has some of the new classes.

When it finishes, the model's classes will include secret_access,
file_read_traversal and reverse_shell_c2 alongside the ones it already knows.

---

### If you get stuck
Tell me what the pod shell has available (run `which sh bash python3 curl nc`
inside it) and what the Atomic test printed. I can help you make the test run and
feed the results in — I just won't supply the attack commands themselves; those
come from Atomic Red Team.
