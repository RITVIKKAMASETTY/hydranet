package telemetry

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// DefaultExportMaxBytes is the size at which an export file is rotated.
const DefaultExportMaxBytes int64 = 256 << 20

// JSONLExporter writes events as JSON lines for dataset building.
// Files are named events-<node>-<unix-nanos>.jsonl and rotated by size.
type JSONLExporter struct {
	dir      string
	node     string
	maxBytes int64

	mu      sync.Mutex
	file    *os.File
	writer  *bufio.Writer
	written int64
}

func NewJSONLExporter(dir, node string, maxBytes int64) (*JSONLExporter, error) {
	if dir == "" {
		return nil, fmt.Errorf("export directory cannot be empty")
	}
	if node == "" {
		node = "unknown"
	}
	if maxBytes <= 0 {
		maxBytes = DefaultExportMaxBytes
	}

	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("create export directory: %w", err)
	}

	exporter := &JSONLExporter{dir: dir, node: node, maxBytes: maxBytes}
	if err := exporter.rotate(); err != nil {
		return nil, err
	}

	return exporter, nil
}

func (e *JSONLExporter) Write(event Event) error {
	line, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("encode event: %w", err)
	}
	line = append(line, '\n')

	e.mu.Lock()
	defer e.mu.Unlock()

	if e.file == nil {
		return fmt.Errorf("exporter is closed")
	}

	if e.written+int64(len(line)) > e.maxBytes && e.written > 0 {
		if err := e.rotate(); err != nil {
			return err
		}
	}

	n, err := e.writer.Write(line)
	e.written += int64(n)
	if err != nil {
		return fmt.Errorf("write event: %w", err)
	}

	return nil
}

// Flush writes buffered events to disk.
func (e *JSONLExporter) Flush() error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.writer == nil {
		return nil
	}
	return e.writer.Flush()
}

func (e *JSONLExporter) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()

	return e.closeCurrent()
}

func (e *JSONLExporter) closeCurrent() error {
	if e.file == nil {
		return nil
	}

	flushErr := e.writer.Flush()
	closeErr := e.file.Close()
	e.file = nil
	e.writer = nil

	if flushErr != nil {
		return fmt.Errorf("flush export file: %w", flushErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close export file: %w", closeErr)
	}
	return nil
}

func (e *JSONLExporter) rotate() error {
	if err := e.closeCurrent(); err != nil {
		return err
	}

	name := fmt.Sprintf("events-%s-%d.jsonl", e.node, time.Now().UnixNano())
	file, err := os.OpenFile(
		filepath.Join(e.dir, name),
		os.O_CREATE|os.O_EXCL|os.O_WRONLY,
		0o640,
	)
	if err != nil {
		return fmt.Errorf("open export file: %w", err)
	}

	e.file = file
	e.writer = bufio.NewWriterSize(file, 1<<20)
	e.written = 0

	return nil
}
