//go:build linux

package main

import (
	"fmt"
	"io"
	"sync"

	"github.com/yafuzzer/yafuzzer-watchdog/internal/watchdog"
)

// consoleStore copies only target output. Watchdog journal messages and all
// persistence remain the responsibility of the underlying Store.
type consoleStore struct {
	watchdog.Store
	mu      sync.Mutex
	console io.Writer
	err     error
}

func (s *consoleStore) WriteOutput(stream watchdog.Stream, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.Store.WriteOutput(stream, data); err != nil {
		return err
	}
	if s.console != nil && len(data) != 0 {
		n, err := s.console.Write(data)
		if err == nil && n != len(data) {
			err = io.ErrShortWrite
		}
		if err != nil {
			// A broken console must not turn a successfully persisted session
			// into a storage failure or discard subsequent target output.
			s.err = fmt.Errorf("write fuzzer console output: %w", err)
			s.console = nil
		}
	}
	return nil
}

func (s *consoleStore) consoleError() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}
