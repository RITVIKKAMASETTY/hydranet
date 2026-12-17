"""LightGBM window classifier, threshold calibration and the decision policy.

Decision policy (per Pod, per window):

- alert   = any rule hit, or P(attack) >= tau_alert, or envelope score >= tau_anomaly
- isolate = an ``isolate`` rule hit, or P(attack) >= tau_isolate in this
            window and the previous one (consecutive windows of the same Pod).
            Anomalies alone never isolate: their class is unknown.
- class   = most severe rule label if a rule hit, else the model's most likely
            attack class if the model alerts, else "anomaly"
- explanation = the rules that hit, else the model's top feature contributions,
            else the features beyond the benign envelope

P(attack) = 1 - P(benign). The thresholds come from benign validation windows:
tau_alert and tau_anomaly each keep the benign alert rate at or below the
target (0.1%), and tau_isolate is set above every benign pair of consecutive
windows.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

import lightgbm as lgb
import numpy as np
import pandas as pd

from common import BENIGN, CLASS_PRIORITY, FEATURE_COLUMNS, KEYS
from envelope import Envelope
from rules import apply_rules

PARAMS = {
    "objective": "multiclass",
    "learning_rate": 0.05,
    "num_leaves": 31,
    "max_depth": 8,
    "min_data_in_leaf": 20,
    "feature_fraction": 0.9,
    "bagging_fraction": 0.9,
    "bagging_freq": 1,
    "lambda_l2": 1.0,
    "verbosity": -1,
    "deterministic": True,
    "force_col_wise": True,
    "num_threads": 1,
}
MAX_ROUNDS = 600
EARLY_STOP = 40
HARD_NEGATIVE_WEIGHT = 3.0
TAU_ALERT_FLOOR = 0.5
TAU_ISOLATE_FLOOR = 0.8
TAU_CAP = 0.999
ANOMALY_FLOOR = 1.0  # at least one feature a full benign-max step beyond the envelope
ANOMALY = "anomaly"


@dataclass
class Policy:
    classes: list[str]
    feature_columns: list[str]
    tau_alert: float
    tau_isolate: float
    stride_s: int
    window_s: int
    consecutive: int = 2
    tau_anomaly: float = ANOMALY_FLOOR
    calibration: dict = field(default_factory=dict)

    def save(self, path: Path) -> None:
        path.write_text(json.dumps(asdict(self), indent=2))

    @classmethod
    def load(cls, path: Path) -> Policy:
        return cls(**json.loads(path.read_text()))


# --------------------------------------------------------------------------
# Training
# --------------------------------------------------------------------------

def training_frame(windows: pd.DataFrame, split: str) -> pd.DataFrame:
    rows = windows[(windows["split"] == split) & (windows["exclude_recommended"] == 0)]
    return rows


def class_list(train: pd.DataFrame) -> list[str]:
    present = set(train["y_primary"])
    attacks = [c for c in CLASS_PRIORITY if c in present]
    attacks += sorted(present - set(CLASS_PRIORITY) - {BENIGN})
    return [BENIGN] + attacks


def sample_weights(frame: pd.DataFrame) -> np.ndarray:
    """Square-root inverse class frequency, and extra weight on hard negatives."""
    counts = frame["y_primary"].value_counts()
    largest = counts.max()
    weights = frame["y_primary"].map(lambda c: (largest / counts[c]) ** 0.5).to_numpy(dtype=float).copy()
    hard = (frame["any_hard_negative"].to_numpy() > 0) & (frame["y_primary"].to_numpy() == BENIGN)
    weights[hard] *= HARD_NEGATIVE_WEIGHT
    return weights


def fit(windows: pd.DataFrame, seed: int = 7) -> tuple[lgb.Booster, list[str], dict]:
    train = training_frame(windows, "train")
    classes = class_list(train)
    if len(classes) < 2:
        raise ValueError("training split has no attack windows: add attack runs or use a different split")
    index = {c: i for i, c in enumerate(classes)}

    params = dict(PARAMS, num_class=len(classes), seed=seed,
                  min_data_in_leaf=int(max(3, min(PARAMS["min_data_in_leaf"], len(train) // 50))))
    train_set = lgb.Dataset(train[FEATURE_COLUMNS].astype(float), label=train["y_primary"].map(index),
                            weight=sample_weights(train), feature_name=FEATURE_COLUMNS, free_raw_data=False)

    val = training_frame(windows, "val")
    val = val[val["y_primary"].isin(index)]
    info = {"train_windows": len(train), "val_windows_for_early_stopping": len(val), "params": params}
    if len(val) and val["y_primary"].nunique() > 1:
        val_set = lgb.Dataset(val[FEATURE_COLUMNS].astype(float), label=val["y_primary"].map(index),
                              weight=sample_weights(val), reference=train_set)
        booster = lgb.train(params, train_set, num_boost_round=MAX_ROUNDS, valid_sets=[val_set],
                            callbacks=[lgb.early_stopping(EARLY_STOP, verbose=False)])
        info["best_iteration"] = booster.best_iteration
    else:
        booster = lgb.train(params, train_set, num_boost_round=200)
        info["best_iteration"] = 200
        info["warning"] = "no usable validation split: trained a fixed 200 rounds without early stopping"
    return booster, classes, info


def predict_proba(booster: lgb.Booster | None, windows: pd.DataFrame) -> np.ndarray:
    """Class probabilities; without a booster (benign-only policy) every window is benign."""
    if booster is None:
        return np.ones((len(windows), 1))
    return booster.predict(windows[FEATURE_COLUMNS].astype(float), num_iteration=booster.best_iteration or None)


# --------------------------------------------------------------------------
# Calibration and decisions
# --------------------------------------------------------------------------

def previous_score(windows: pd.DataFrame, score: np.ndarray, stride_s: int) -> np.ndarray:
    """Score of the same Pod's immediately preceding window, or 0 if there is none."""
    frame = windows[KEYS + ["window_start"]].copy()
    frame["score"] = score
    frame["order"] = np.arange(len(frame))
    frame = frame.sort_values(KEYS + ["window_start"], kind="stable")
    same_pod = (frame[KEYS] == frame[KEYS].shift()).all(axis=1)
    adjacent = (frame["window_start"] - frame["window_start"].shift()) == pd.Timedelta(seconds=stride_s)
    prev = frame["score"].shift().where(same_pod & adjacent, 0.0).fillna(0.0)
    out = np.zeros(len(frame))
    out[frame["order"].to_numpy()] = prev.to_numpy()
    return out


def _just_above(value: float) -> float:
    return float(np.nextafter(value, 1.0))


def calibrate(windows: pd.DataFrame, proba: np.ndarray, classes: list[str], stride_s: int, window_s: int,
              target_alert_rate: float = 0.001, envelope: Envelope | None = None) -> Policy:
    benign_col = classes.index(BENIGN)
    p_attack = 1.0 - proba[:, benign_col]
    val = ((windows["split"] == "val") & (windows["y_primary"] == BENIGN)
           & (windows["exclude_recommended"] == 0)).to_numpy()
    calibration: dict = {"target_alert_rate": target_alert_rate, "benign_val_windows": int(val.sum())}

    tau_anomaly = ANOMALY_FLOOR
    if val.sum() == 0:
        tau_alert, tau_isolate = TAU_ALERT_FLOOR, 0.9
        calibration["warning"] = "no benign validation windows: default thresholds used"
    else:
        scores = np.sort(p_attack[val])[::-1]
        allowed = int(np.floor(target_alert_rate * len(scores)))
        tau_alert = _just_above(scores[allowed]) if allowed < len(scores) else TAU_ALERT_FLOOR
        pair = np.minimum(p_attack, previous_score(windows, p_attack, stride_s))
        tau_isolate = _just_above(float(pair[val].max()))
        if envelope is not None:
            anomaly = np.sort(envelope.score(windows[val]))[::-1]
            tau_anomaly = max(ANOMALY_FLOOR, _just_above(anomaly[allowed]) if allowed < len(anomaly) else 0.0)
        calibration.update(raw_tau_alert=float(tau_alert), raw_tau_isolate=float(tau_isolate))
        if len(scores) < 1 / target_alert_rate:
            calibration["warning"] = (f"only {len(scores)} benign validation windows: a {target_alert_rate:.1%} "
                                      "alert rate cannot be resolved; threshold is above every benign window")

    tau_alert = float(min(max(tau_alert, TAU_ALERT_FLOOR), TAU_CAP))
    tau_isolate = float(min(max(tau_isolate, tau_alert, TAU_ISOLATE_FLOOR), TAU_CAP))
    return Policy(classes=classes, feature_columns=list(FEATURE_COLUMNS), tau_alert=tau_alert,
                  tau_isolate=tau_isolate, stride_s=stride_s, window_s=window_s, tau_anomaly=float(tau_anomaly),
                  calibration=calibration)


def explain(booster: lgb.Booster, windows: pd.DataFrame, class_index: np.ndarray, top: int = 3) -> list[str]:
    """Top positive feature contributions towards each row's predicted class."""
    if len(windows) == 0:
        return []
    contrib = booster.predict(windows[FEATURE_COLUMNS].astype(float), pred_contrib=True,
                              num_iteration=booster.best_iteration or None)
    width = len(FEATURE_COLUMNS) + 1
    values = windows[FEATURE_COLUMNS].to_numpy(dtype=float)
    out = []
    for row, k in enumerate(class_index):
        parts = contrib[row, k * width:(k + 1) * width - 1]
        order = np.argsort(parts)[::-1][:top]
        terms = [f"{FEATURE_COLUMNS[j]}={values[row, j]:g} (+{parts[j]:.2f})" for j in order if parts[j] > 0]
        out.append("model: " + ", ".join(terms) if terms else "model: score above threshold")
    return out


def decide(windows: pd.DataFrame, booster: lgb.Booster | None, policy: Policy,
           envelope: Envelope | None = None) -> pd.DataFrame:
    proba = predict_proba(booster, windows)
    classes = policy.classes
    benign_col = classes.index(BENIGN)
    p_attack = 1.0 - proba[:, benign_col]
    attack_proba = proba.copy()
    attack_proba[:, benign_col] = -1
    model_idx = attack_proba.argmax(axis=1)
    model_class = np.array(classes)[model_idx]

    rules = apply_rules(windows)
    rule_hit = rules["rule_hits"].map(bool).to_numpy()
    model_alert = p_attack >= policy.tau_alert
    pair = np.minimum(p_attack, previous_score(windows, p_attack, policy.stride_s))
    model_isolate = pair >= policy.tau_isolate

    anomaly_score = envelope.score(windows) if envelope is not None else np.zeros(len(windows))
    anomaly = anomaly_score >= policy.tau_anomaly

    alert = rule_hit | model_alert | anomaly
    isolate = rules["rule_isolate"].to_numpy() | model_isolate
    pred = np.where(rule_hit, rules["rule_label"].fillna("").to_numpy(),
                    np.where(model_alert, model_class, ANOMALY))
    pred = np.where(alert, pred, BENIGN)

    explanation = np.array([""] * len(windows), dtype=object)
    for i in np.flatnonzero(rule_hit):
        explanation[i] = "rules: " + ", ".join(rules["rule_hits"].iloc[i])
    model_only = np.flatnonzero(model_alert & ~rule_hit)
    if len(model_only):
        texts = explain(booster, windows.iloc[model_only], model_idx[model_only])
        for i, text in zip(model_only, texts, strict=True):
            explanation[i] = f"{text}; p_attack={p_attack[i]:.3f}"
    anomaly_only = np.flatnonzero(anomaly & ~model_alert & ~rule_hit)
    if len(anomaly_only):
        for i, text in zip(anomaly_only, envelope.explain(windows.iloc[anomaly_only]), strict=True):
            explanation[i] = f"{text}; score={anomaly_score[i]:.2f}"

    return pd.DataFrame({
        "p_attack": p_attack, "anomaly_score": anomaly_score, "anomaly": anomaly, "model_class": model_class,
        "rule_hits": rules["rule_hits"].to_numpy(),
        "rule_isolate": rules["rule_isolate"].to_numpy(), "model_isolate": model_isolate,
        "alert": alert, "isolate": isolate, "pred_class": pred, "explanation": explanation,
    }, index=windows.index)
