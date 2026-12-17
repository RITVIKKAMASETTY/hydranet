package detection

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
)

// Model is a LightGBM multiclass model read from its text format
// (Booster.save_model). Only numerical splits are supported, which is all
// the window classifier uses.
type Model struct {
	NumClass     int
	FeatureNames []string
	trees        []tree
}

type tree struct {
	splitFeature  []int
	threshold     []float64
	decisionType  []uint8
	leftChild     []int
	rightChild    []int
	leafValue     []float64
	internalValue []float64
}

const zeroThreshold = 1e-35

// LoadModel reads model.txt, or model.txt.gz when given a .gz path.
func LoadModel(path string) (*Model, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	var reader io.Reader = file
	if strings.HasSuffix(path, ".gz") {
		gz, err := gzip.NewReader(file)
		if err != nil {
			return nil, fmt.Errorf("open %s: %w", path, err)
		}
		defer gz.Close()
		reader = gz
	}
	model, err := ParseModel(reader)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return model, nil
}

// ParseModel parses a LightGBM text model.
func ParseModel(r io.Reader) (*Model, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 1<<20), 64<<20)

	model := &Model{}
	var current map[string]string
	flush := func() error {
		if current == nil {
			return nil
		}
		t, err := parseTree(current)
		if err != nil {
			return fmt.Errorf("tree %d: %w", len(model.trees), err)
		}
		model.trees = append(model.trees, t)
		current = nil
		return nil
	}

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		switch {
		case strings.HasPrefix(line, "Tree="):
			if err := flush(); err != nil {
				return nil, err
			}
			current = map[string]string{}
		case line == "end of trees":
			if err := flush(); err != nil {
				return nil, err
			}
			return model.finish()
		case strings.Contains(line, "="):
			key, value, _ := strings.Cut(line, "=")
			if current != nil {
				current[key] = value
				continue
			}
			switch key {
			case "num_class":
				n, err := strconv.Atoi(value)
				if err != nil {
					return nil, fmt.Errorf("num_class: %w", err)
				}
				model.NumClass = n
			case "feature_names":
				model.FeatureNames = strings.Fields(value)
			case "objective":
				if !strings.HasPrefix(value, "multiclass") {
					return nil, fmt.Errorf("objective %q is not supported, want multiclass", value)
				}
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("missing \"end of trees\"")
}

func (m *Model) finish() (*Model, error) {
	if m.NumClass < 2 {
		return nil, fmt.Errorf("num_class %d, want at least 2", m.NumClass)
	}
	if len(m.trees) == 0 || len(m.trees)%m.NumClass != 0 {
		return nil, fmt.Errorf("%d trees is not a multiple of %d classes", len(m.trees), m.NumClass)
	}
	for i, t := range m.trees {
		for _, f := range t.splitFeature {
			if f < 0 || f >= len(m.FeatureNames) {
				return nil, fmt.Errorf("tree %d splits on feature %d of %d", i, f, len(m.FeatureNames))
			}
		}
	}
	return m, nil
}

func parseTree(fields map[string]string) (tree, error) {
	leaves, err := strconv.Atoi(fields["num_leaves"])
	if err != nil {
		return tree{}, fmt.Errorf("num_leaves: %w", err)
	}
	if fields["num_cat"] != "" && fields["num_cat"] != "0" {
		return tree{}, fmt.Errorf("categorical splits are not supported")
	}
	var t tree
	if t.leafValue, err = floats(fields["leaf_value"]); err != nil {
		return t, fmt.Errorf("leaf_value: %w", err)
	}
	if len(t.leafValue) != leaves {
		return t, fmt.Errorf("%d leaf values for %d leaves", len(t.leafValue), leaves)
	}
	if leaves == 1 {
		return t, nil
	}
	if t.splitFeature, err = ints(fields["split_feature"]); err != nil {
		return t, fmt.Errorf("split_feature: %w", err)
	}
	if t.threshold, err = floats(fields["threshold"]); err != nil {
		return t, fmt.Errorf("threshold: %w", err)
	}
	if t.leftChild, err = ints(fields["left_child"]); err != nil {
		return t, fmt.Errorf("left_child: %w", err)
	}
	if t.rightChild, err = ints(fields["right_child"]); err != nil {
		return t, fmt.Errorf("right_child: %w", err)
	}
	if t.internalValue, err = floats(fields["internal_value"]); err != nil {
		return t, fmt.Errorf("internal_value: %w", err)
	}
	types, err := ints(fields["decision_type"])
	if err != nil {
		return t, fmt.Errorf("decision_type: %w", err)
	}
	inner := leaves - 1
	for name, n := range map[string]int{"split_feature": len(t.splitFeature), "threshold": len(t.threshold),
		"left_child": len(t.leftChild), "right_child": len(t.rightChild), "decision_type": len(types),
		"internal_value": len(t.internalValue)} {
		if n != inner {
			return t, fmt.Errorf("%s has %d entries, want %d", name, n, inner)
		}
	}
	t.decisionType = make([]uint8, inner)
	for i, v := range types {
		if v&1 != 0 {
			return t, fmt.Errorf("categorical splits are not supported")
		}
		t.decisionType[i] = uint8(v)
	}
	return t, nil
}

func floats(s string) ([]float64, error) {
	fields := strings.Fields(s)
	out := make([]float64, len(fields))
	for i, f := range fields {
		v, err := strconv.ParseFloat(f, 64)
		if err != nil {
			return nil, err
		}
		out[i] = v
	}
	return out, nil
}

func ints(s string) ([]int, error) {
	fields := strings.Fields(s)
	out := make([]int, len(fields))
	for i, f := range fields {
		v, err := strconv.Atoi(f)
		if err != nil {
			return nil, err
		}
		out[i] = v
	}
	return out, nil
}

// next returns the child node chosen for x at internal node i (LightGBM's
// NumericalDecision).
func (t *tree) next(i int, x []float64) int {
	value := x[t.splitFeature[i]]
	missing := (t.decisionType[i] >> 2) & 3
	if math.IsNaN(value) && missing != 2 {
		value = 0
	}
	if (missing == 1 && math.Abs(value) <= zeroThreshold) || (missing == 2 && math.IsNaN(value)) {
		if t.decisionType[i]&2 != 0 {
			return t.leftChild[i]
		}
		return t.rightChild[i]
	}
	if value <= t.threshold[i] {
		return t.leftChild[i]
	}
	return t.rightChild[i]
}

func (t *tree) leaf(x []float64) int {
	if len(t.splitFeature) == 0 {
		return 0
	}
	node := 0
	for node >= 0 {
		node = t.next(node, x)
	}
	return ^node
}

// Predict returns class probabilities (softmax of the summed raw scores).
func (m *Model) Predict(x []float64) []float64 {
	raw := make([]float64, m.NumClass)
	for i := range m.trees {
		t := &m.trees[i]
		raw[i%m.NumClass] += t.leafValue[t.leaf(x)]
	}
	return softmax(raw)
}

func softmax(raw []float64) []float64 {
	maxValue := math.Inf(-1)
	for _, v := range raw {
		maxValue = math.Max(maxValue, v)
	}
	sum := 0.0
	out := make([]float64, len(raw))
	for i, v := range raw {
		out[i] = math.Exp(v - maxValue)
		sum += out[i]
	}
	for i := range out {
		out[i] /= sum
	}
	return out
}

// Contribution is one feature's share of a class score.
type Contribution struct {
	Feature string
	Value   float64 // the feature's value in the window
	Score   float64 // change in raw score attributed to the feature
}

// Contributions attributes class k's raw score to features by walking each
// tree's decision path and crediting every split with the change in node
// value it causes (Saabas path attribution). It returns the top positive
// contributions, largest first.
func (m *Model) Contributions(x []float64, k, top int) []Contribution {
	scores := make([]float64, len(m.FeatureNames))
	for i := k; i < len(m.trees); i += m.NumClass {
		t := &m.trees[i]
		if len(t.splitFeature) == 0 {
			continue
		}
		node := 0
		value := t.internalValue[0]
		for node >= 0 {
			child := t.next(node, x)
			var childValue float64
			if child < 0 {
				childValue = t.leafValue[^child]
			} else {
				childValue = t.internalValue[child]
			}
			scores[t.splitFeature[node]] += childValue - value
			node, value = child, childValue
		}
	}
	out := make([]Contribution, 0, top)
	for f, s := range scores {
		if s > 0 {
			out = append(out, Contribution{Feature: m.FeatureNames[f], Value: x[f], Score: s})
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Score > out[b].Score })
	if len(out) > top {
		out = out[:top]
	}
	return out
}
