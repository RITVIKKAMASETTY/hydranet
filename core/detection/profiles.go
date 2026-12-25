package detection

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sathwikshetty33/hydranet/core/telemetry"
)

// Profiles is a Detector with one engine per fine-tuned application. An
// application is a namespace. All other namespaces use the base model.
type Profiles struct {
	Base       *Engine
	Namespaces map[string]*Engine
}

var _ Detector = (*Profiles)(nil)

// LoadProfiles loads the base model from baseDir and one model from each
// folder in appsDir, which is named after its namespace. An empty appsDir means
// that every namespace uses the base model.
func LoadProfiles(baseDir, appsDir string, lateness time.Duration) (*Profiles, error) {
	base, err := Load(baseDir, lateness)
	if err != nil {
		return nil, err
	}
	p := &Profiles{Base: base, Namespaces: map[string]*Engine{}}
	if appsDir == "" {
		return p, nil
	}
	entries, err := os.ReadDir(appsDir)
	if err != nil {
		return nil, fmt.Errorf("read application models: %w", err)
	}
	for _, entry := range entries {
		dir := filepath.Join(appsDir, entry.Name())
		// Stat follows links: Kubernetes mounts the folders of a volume as links.
		info, err := os.Stat(dir)
		if err != nil {
			return nil, fmt.Errorf("read application models: %w", err)
		}
		if !info.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		engine, err := Load(dir, lateness)
		if err != nil {
			return nil, fmt.Errorf("model for namespace %s: %w", entry.Name(), err)
		}
		p.Namespaces[entry.Name()] = engine
	}
	return p, nil
}

// Observe scores an event with the model of its namespace.
func (p *Profiles) Observe(e telemetry.Event) []Decision {
	if engine, ok := p.Namespaces[e.PodNamespace]; ok {
		return engine.Observe(e)
	}
	return p.Base.Observe(e)
}

// Tick runs every engine's Tick.
func (p *Profiles) Tick(now time.Time) []Decision {
	out := p.Base.Tick(now)
	for _, engine := range p.Namespaces {
		out = append(out, engine.Tick(now)...)
	}
	return out
}
