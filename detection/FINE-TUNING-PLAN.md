# HydraNet Detection — Base Model + Per-Workload Fine-Tuning Plan

Written for: the HydraNet team deciding how the detection model should scale to
many workloads (reviewers: Sathwik, Ritvik).

Status: plan. The base mechanism (`train.py --base`) exists; the workflow does not.

---

## 1. The problem

To onboard a new workload we cannot ask for attack data: attacks are rare, and
nobody wants to be breached to produce a training set. The LightGBM classifier
this project started with needed labelled attacks, so it could not scale beyond
the lab. It also learned the lab's attack Pods rather than the attacks (see
`detection/model/README.md`, results).

## 2. The idea

The sequence model learns what *normal* event sequences look like, from benign
events only. Every running workload produces those for free. That gives two
steps:

- **Base model, trained once by us.** Learns how common containerised software
  behaves: servers accepting and querying, probes, start-up, operator sessions.
- **Fine-tuned model, per workload.** Continues training the base on that
  workload's own benign events. The envelope, novelty baseline and thresholds
  are fitted on the same data.

Rules stay shared. They name attacks and work from the first minute.

## 3. What exists and what is missing

| Piece | Status |
|---|---|
| Sequence model trained on benign events | done (`seqmodel.py`, `core/detection/gru.go`) |
| Continue training from a base model (`train.py --base`) | done, tested on synthetic data only |
| Envelope, novelty baseline, thresholds from benign data | done, fitted offline |
| Base model from more than one application | missing (lab app only) |
| New event types when fine-tuning | missing: the base vocabulary is kept, so a new type stays "unknown" |
| Collecting benign data in the cluster and refreshing a workload's model | missing |
| Behaviour before a workload is fine-tuned | missing |

## 4. Phases

**Phase 1: base model.** Record benign traffic from several different
applications, and train on all of them. Measure on an application that was left
out entirely: false alerts before and after fine-tuning. Decide how the
vocabulary grows, for example by adding rows to the embedding and output layers.

**Phase 2: per-workload fine-tuning.** Run the agent in observe mode on the new
workload, export its events, run `train.py --base`, and deploy the result as that
workload's model. Until then, the workload uses the base model with a higher
threshold, plus the rules. Data from the profiling period must be reviewed: an
attack during it would be learned as normal.

**Phase 3: feedback.** Refit when a workload's behaviour drifts, for example
after a release. Use confirmed incidents to measure detection and to add rules.

### To settle while fine-tuning

- **Unknown events must not become normal.** A new workload's unseen event types all
  become one "unknown" token. Fine-tuning without growing the vocabulary would teach
  the model that "unknown" is normal, attack programs included.
- **Isolation threshold.** It follows the highest severity of any benign Pod, so one
  Pod can set it. Compare a quantile or fixed-length episodes on new benign data and
  new attacks. On the 51 known runs they isolate up to 4 more.
- **False alerts.** 0.12 to 0.16% of benign events alert, above the 0.1% target,
  mostly while Pods start.

## 5. Artifacts

Fine-tuning changes the network weights, so each fine-tuned workload has its own
`model.json` (about 170 KB gzipped), `policy.json`, `envelope.json` and
`baseline.json`. The agent loads one set today. Loading one set per workload,
with the base as fallback, is part of Phase 2.

## 6. Open decisions

1. Which applications go into the base model?
2. Does fine-tuning run in the cluster (automatic) or offline from exported
   events (easier to review)?
