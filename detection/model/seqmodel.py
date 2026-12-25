"""Sequence model: a small GRU that predicts a Pod's next event.

A Pod's events, in time order, are tokens such as
``process_exec:python3.12:app`` (see dataset/features.py). The GRU learns, from
benign Pods only, which event tends to follow which. It reads a Pod's events as
one stream and carries its state from event to event, however far apart they
are. An event it did not expect has a high *surprise* (negative
log-likelihood, in nats):

    p(event) = (1 - EPS) * p_gru(event | events before it) + EPS * p_unigram(event)

The unigram term (add-one token frequencies) bounds the surprise, and gives
events never seen in training a defined, high value instead of an arbitrary one.
model.py adds the surprises up to the Pod's severity.

The model needs no attack examples and has no attack classes. It can be
fine-tuned on one workload's benign events (``fit(..., init=base)``).

core/detection/gru.go is the Go port; it reads model.json.
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass, field
from pathlib import Path

import numpy as np
import torch
from torch import nn

PAD, UNK = 0, 1  # token ids; vocabulary tokens start at 2
EMBED, HIDDEN = 24, 48
EPS = 0.01
PIECE, STEP = 128, 32  # training reads pieces of PIECE events, one starting every STEP events
EPOCHS = 40
PATIENCE = 6
# One application has few pieces, so an epoch is only a few steps.
FINE_TUNE_EPOCHS, FINE_TUNE_PATIENCE = 600, 30
BATCH = 128
LEARNING_RATE = 3e-3
UNK_RATE = 0.02  # share of input tokens hidden in training, so the GRU copes with unknown ones


class NextEvent(nn.Module):
    def __init__(self, vocab_size: int):
        super().__init__()
        self.start = vocab_size  # id of the start-of-stream input
        self.embed = nn.Embedding(vocab_size + 1, EMBED, padding_idx=PAD)
        self.gru = nn.GRU(EMBED, HIDDEN, batch_first=True)
        self.out = nn.Linear(HIDDEN, vocab_size)

    def forward(self, inputs: torch.Tensor) -> torch.Tensor:
        shifted = torch.cat([torch.full((len(inputs), 1), self.start), inputs[:, :-1]], dim=1)
        hidden, _ = self.gru(self.embed(shifted))
        return self.out(hidden)


@dataclass
class SequenceModel:
    vocab: list[str]  # token of id i + 2
    unigram: np.ndarray  # log-probability per id; PAD unused
    net: NextEvent
    info: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.index = {token: i + 2 for i, token in enumerate(self.vocab)}

    def encode(self, sequences: list[list[str]]) -> torch.Tensor:
        width = max(1, max((len(s) for s in sequences), default=1))
        ids = np.zeros((len(sequences), width), dtype=np.int64)
        for row, seq in enumerate(sequences):
            known = [self.index.get(token, UNK) for token in seq]
            ids[row, :len(known)] = known
        return torch.from_numpy(ids)

    def _surprise(self, ids: torch.Tensor, inputs: torch.Tensor | None = None) -> torch.Tensor:
        logp = torch.log_softmax(self.net(ids if inputs is None else inputs), dim=-1)
        gru = logp.gather(2, ids[..., None])[..., 0]
        prior = torch.as_tensor(self.unigram, dtype=gru.dtype)[ids]
        return -torch.logaddexp(gru + math.log(1 - EPS), prior + math.log(EPS)) * (ids != PAD)

    @torch.no_grad()
    def surprises(self, sequences: list[list[str]]) -> list[np.ndarray]:
        """Surprise of every event of each stream."""
        self.net.eval().double()
        out: list[np.ndarray] = [np.zeros(0)] * len(sequences)
        order = sorted(range(len(sequences)), key=lambda i: len(sequences[i]))  # little padding per batch
        for lo in range(0, len(order), 16):
            batch = order[lo:lo + 16]
            values = self._surprise(self.encode([sequences[i] for i in batch])).numpy()
            for row, i in enumerate(batch):
                out[i] = values[row, :len(sequences[i])]
        return out

    def save(self, path: Path) -> None:
        weights = {name: np.asarray(value.double(), dtype=float).tolist()
                   for name, value in self.net.state_dict().items()}
        path.write_text(json.dumps({
            "kind": "gru-next-event", "vocab": self.vocab, "unigram": self.unigram.tolist(),
            "eps": EPS, "embed": EMBED, "hidden": HIDDEN,
            "weights": weights, "info": self.info}))

    @classmethod
    def load(cls, path: Path) -> SequenceModel:
        raw = json.loads(path.read_text())
        if raw["eps"] != EPS:
            raise ValueError(f"{path}: written with another EPS; retrain")
        net = NextEvent(len(raw["vocab"]) + 2).double()
        net.load_state_dict({k: torch.tensor(v, dtype=torch.float64) for k, v in raw["weights"].items()})
        return cls(raw["vocab"], np.array(raw["unigram"]), net, raw["info"])


def extend(base: SequenceModel, tokens: set[str]) -> SequenceModel:
    """A copy of ``base`` that also knows ``tokens``.

    Without this, all new events of another application would be the one UNK token.
    Fine-tuning would then teach the model that unknown events are normal, those of
    an attack included. New tokens start with the weights of UNK, so the copy finds
    them as surprising as before until it is trained.
    """
    vocab = base.vocab + sorted(tokens - set(base.vocab))
    old, size = len(base.vocab) + 2, len(vocab) + 2
    net = NextEvent(size)
    source, target = base.net.state_dict(), net.state_dict()
    with torch.no_grad():
        for name, value in target.items():
            if name in ("embed.weight", "out.weight", "out.bias"):
                value[:old] = source[name][:old]
                value[old:size] = source[name][UNK]
            else:
                value.copy_(source[name])
        target["embed.weight"][size] = source["embed.weight"][old]  # the start-of-stream input stays last
    return SequenceModel(vocab, np.concatenate([base.unigram, np.full(size - old, base.unigram[UNK])]), net,
                         dict(base.info))


def _pieces(streams: list[list[str]]) -> list[list[str]]:
    """Overlapping pieces, so that training also starts in the middle of a stream."""
    return [s[i:i + PIECE] for s in streams for i in range(0, len(s), STEP) if len(s[i:i + PIECE]) >= 4]


def _unique(model: SequenceModel, sequences: list[list[str]]) -> tuple[torch.Tensor, torch.Tensor]:
    """Distinct pieces, weighted by the square root of how often they occur."""
    ids, counts = torch.unique(model.encode(sequences), dim=0, return_counts=True)
    return ids, counts.float().sqrt()


def fit(train: list[list[str]], val: list[list[str]], seed: int = 7, epochs: int | None = None,
        init: SequenceModel | None = None) -> SequenceModel:
    """Train on benign event streams, keeping the epoch with the lowest loss on ``val``.

    ``init`` starts from an existing model (fine-tuning) and adds the new event types.
    """
    limit, patience = (FINE_TUNE_EPOCHS, FINE_TUNE_PATIENCE) if init else (EPOCHS, PATIENCE)
    epochs = epochs or limit
    train, val = _pieces(train), _pieces(val)
    if not train:
        raise ValueError("no benign training events")
    torch.manual_seed(seed)
    tokens = {token for seq in train for token in seq}
    if init:
        model = extend(init, tokens)
    else:
        model = SequenceModel(sorted(tokens), np.zeros(len(tokens) + 2), NextEvent(len(tokens) + 2))
    vocab, net = model.vocab, model.net
    counts = np.ones(len(vocab) + 2)
    counts[PAD] = 0
    for seq in train:
        for token in seq:
            counts[model.index.get(token, UNK)] += 1
    with np.errstate(divide="ignore"):
        model.unigram = np.maximum(np.log(counts / counts.sum()), -1e9)  # finite, for JSON

    ids, weight = _unique(model, train)
    val_ids, val_weight = _unique(model, val) if val else (None, None)
    optimizer = torch.optim.Adam(net.parameters(), lr=LEARNING_RATE)

    def loss_of(batch: torch.Tensor, w: torch.Tensor, inputs: torch.Tensor | None = None) -> torch.Tensor:
        return ((model._surprise(batch, inputs).sum(1) * w).sum() / ((batch != PAD).sum(1) * w).sum())

    best, best_state, best_epoch, epoch = math.inf, None, 0, 0
    for epoch in range(1, epochs + 1):
        net.train()
        for rows in torch.randperm(len(ids)).split(BATCH):
            batch = ids[rows]
            batch = batch[:, :int((batch != PAD).sum(1).max())]
            hide = (torch.rand(batch.shape) < UNK_RATE) & (batch != PAD)
            loss = loss_of(batch, weight[rows], batch.masked_fill(hide, UNK))
            optimizer.zero_grad()
            loss.backward()
            nn.utils.clip_grad_norm_(net.parameters(), 1.0)
            optimizer.step()
        if val_ids is None:
            continue
        net.eval()
        with torch.no_grad():
            parts = [(loss_of(val_ids[rows], val_weight[rows]).item(), len(rows))
                     for rows in torch.arange(len(val_ids)).split(512)]
        current = sum(v * n for v, n in parts) / len(val_ids)
        if current < best - 1e-4:
            best, best_epoch = current, epoch
            best_state = {k: v.clone() for k, v in net.state_dict().items()}
        elif epoch - best_epoch >= patience:
            break
    if best_state is not None:
        net.load_state_dict(best_state)
    model.info = {"epochs": epoch, "best_epoch": best_epoch or epoch, "seed": seed, "fine_tuned": init is not None,
                  "new_event_types": len(vocab) - len(init.vocab) if init else 0,
                  "val_loss": best if best_state is not None else None, "train_sequences": len(train),
                  "distinct_sequences": len(ids), "parameters": sum(p.numel() for p in net.parameters())}
    return model
