//go:build linux

package main

import (
	"bytes"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/yafuzzer/yafuzzer-watchdog/internal/watchdog"
)

const (
	consoleQueue = 256
	consoleChunk = 4096
	consoleWait  = 200 * time.Millisecond
)

// consoleStore serializes journal writes and mirrors the same chunks in order.
// Only the journal can fail the session; the console is never on its I/O path.
type consoleStore struct {
	watchdog.Store
	mu     sync.Mutex
	mirror *consoleMirror
}

func (s *consoleStore) WriteOutput(stream watchdog.Stream, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.Store.WriteOutput(stream, data); err != nil {
		return err
	}
	if s.mirror != nil {
		s.mirror.enqueue(data)
	}
	return nil
}

type consoleMirror struct {
	queue   chan []byte
	done    chan error
	dropped bool // Accessed by serialized producers, then by the caller after Run.
}

func newConsoleMirror(w io.Writer) *consoleMirror {
	m := &consoleMirror{queue: make(chan []byte, consoleQueue), done: make(chan error, 1)}
	go func() {
		for data := range m.queue {
			if err := writeOutput(w, data); err != nil {
				m.done <- err
				return
			}
		}
		m.done <- nil
	}()
	return m
}

// Stop mirroring on the first overflow, so any displayed output is a prefix.
// Each entry owns its bytes; the reader may reuse its buffer as soon as we return.
func (m *consoleMirror) enqueue(data []byte) {
	for len(data) > 0 && !m.dropped {
		if len(m.queue) == cap(m.queue) {
			m.dropped = true
			return
		}
		n := min(len(data), consoleChunk)
		m.queue <- bytes.Clone(data[:n])
		data = data[n:]
	}
}

// A blocked writer can outlive finish, but never delays process supervision or
// prevents the CLI from exiting. Do not write more to that writer on timeout.
func (m *consoleMirror) finish() (ok bool, warning string) {
	close(m.queue)
	select {
	case err := <-m.done:
		if err != nil {
			return true, fmt.Sprintf("live output stopped: %v; see run.log", err)
		}
		if m.dropped {
			return true, "live output truncated; see run.log"
		}
		return true, ""
	case <-time.After(consoleWait):
		return false, ""
	}
}

func writeOutput(w io.Writer, data []byte) error {
	n, err := w.Write(data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}

func writeBounded(w io.Writer, data []byte) error {
	done := make(chan error, 1)
	go func() { done <- writeOutput(w, data) }()
	select {
	case err := <-done:
		return err
	case <-time.After(consoleWait):
		return fmt.Errorf("output not accepted within %s", consoleWait)
	}
}
