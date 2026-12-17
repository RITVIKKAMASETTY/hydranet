package detection

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
)

// Model is the sequence model of detection/model/seqmodel.py: a small GRU that
// predicts a Pod's next event token. The surprise of an event is its negative
// log-likelihood given the events before it, in nats. The model reads a Pod's
// events as one stream; a Stream carries its state from event to event.
type Model struct {
	Kind    string    `json:"kind"`
	Vocab   []string  `json:"vocab"`   // token of id i+2; id 0 is padding, id 1 any unknown token
	Unigram []float64 `json:"unigram"` // log-probability per id
	Eps     float64   `json:"eps"`     // weight of the unigram term
	Embed   int       `json:"embed"`
	Hidden  int       `json:"hidden"`
	Weights struct {
		Embed  [][]float64 `json:"embed.weight"`
		InputW [][]float64 `json:"gru.weight_ih_l0"` // rows: reset, update, candidate gates
		StateW [][]float64 `json:"gru.weight_hh_l0"`
		InputB []float64   `json:"gru.bias_ih_l0"`
		StateB []float64   `json:"gru.bias_hh_l0"`
		OutW   [][]float64 `json:"out.weight"`
		OutB   []float64   `json:"out.bias"`
	} `json:"weights"`

	index map[string]int
}

const (
	modelKind = "gru-next-event"
	unknownID = 1
	firstID   = 2
)

// LoadModel reads model.json, or a gzip of it if the name ends in .gz.
func LoadModel(path string) (*Model, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var reader io.Reader = file
	if strings.HasSuffix(path, ".gz") {
		zip, err := gzip.NewReader(file)
		if err != nil {
			return nil, fmt.Errorf("open %s: %w", path, err)
		}
		defer zip.Close()
		reader = zip
	}
	m := &Model{}
	if err := json.NewDecoder(reader).Decode(m); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if err := m.prepare(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return m, nil
}

// prepare checks every shape, so that scoring cannot index out of range.
func (m *Model) prepare() error {
	if m.Kind != modelKind {
		return fmt.Errorf("model kind %q, want %q", m.Kind, modelKind)
	}
	if m.Embed <= 0 || m.Hidden <= 0 || m.Eps <= 0 || m.Eps >= 1 {
		return fmt.Errorf("invalid model settings")
	}
	ids, gates := len(m.Vocab)+firstID, 3*m.Hidden
	w := &m.Weights
	ok := len(m.Unigram) == ids && isShape(w.Embed, ids+1, m.Embed) &&
		isShape(w.InputW, gates, m.Embed) && isShape(w.StateW, gates, m.Hidden) &&
		len(w.InputB) == gates && len(w.StateB) == gates &&
		isShape(w.OutW, ids, m.Hidden) && len(w.OutB) == ids
	if !ok {
		return fmt.Errorf("model weights do not match its vocabulary and layer sizes")
	}
	m.index = make(map[string]int, len(m.Vocab))
	for i, token := range m.Vocab {
		m.index[token] = i + firstID
	}
	return nil
}

func isShape(matrix [][]float64, rows, cols int) bool {
	if len(matrix) != rows {
		return false
	}
	for _, row := range matrix {
		if len(row) != cols {
			return false
		}
	}
	return true
}

// Stream is the model's state after the events of one Pod so far.
type Stream struct {
	model       *Model
	state, next []float64
	logits      []float64
	input       int // id of the last event
}

// NewStream starts a Pod's event stream.
func (m *Model) NewStream() *Stream {
	return &Stream{model: m, state: make([]float64, m.Hidden), next: make([]float64, m.Hidden),
		logits: make([]float64, len(m.Weights.OutW)), input: len(m.Weights.Embed) - 1} // the start-of-stream input
}

// Surprise returns the surprise of the Pod's next event and moves past it.
func (s *Stream) Surprise(token string) float64 {
	m := s.model
	m.step(m.Weights.Embed[s.input], s.state, s.next)
	s.state, s.next = s.next, s.state

	highest := math.Inf(-1)
	for i, row := range m.Weights.OutW {
		s.logits[i] = dot(row, s.state) + m.Weights.OutB[i]
		highest = math.Max(highest, s.logits[i])
	}
	total := 0.0
	for _, v := range s.logits {
		total += math.Exp(v - highest)
	}
	id, known := m.index[token]
	if !known {
		id = unknownID
	}
	s.input = id
	logp := s.logits[id] - highest - math.Log(total)
	return -logAddExp(logp+math.Log(1-m.Eps), m.Unigram[id]+math.Log(m.Eps))
}

// step is one GRU step in PyTorch's formulation, writing the new state to next.
func (m *Model) step(x, state, next []float64) {
	w, h := &m.Weights, m.Hidden
	for i := range next {
		reset := sigmoid(dot(w.InputW[i], x) + w.InputB[i] + dot(w.StateW[i], state) + w.StateB[i])
		update := sigmoid(dot(w.InputW[h+i], x) + w.InputB[h+i] + dot(w.StateW[h+i], state) + w.StateB[h+i])
		candidate := math.Tanh(dot(w.InputW[2*h+i], x) + w.InputB[2*h+i] +
			reset*(dot(w.StateW[2*h+i], state)+w.StateB[2*h+i]))
		next[i] = (1-update)*candidate + update*state[i]
	}
}

func dot(a, b []float64) float64 {
	sum := 0.0
	for i, v := range a {
		sum += v * b[i]
	}
	return sum
}

func sigmoid(x float64) float64 { return 1 / (1 + math.Exp(-x)) }

func logAddExp(a, b float64) float64 {
	if a < b {
		a, b = b, a
	}
	return a + math.Log1p(math.Exp(b-a))
}
