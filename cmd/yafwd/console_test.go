//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/yafuzzer/yafuzzer-watchdog/internal/storage"
	"github.com/yafuzzer/yafuzzer-watchdog/internal/watchdog"
)

func TestConsoleCopiesTargetBytesButNotJournalMessages(t *testing.T) {
	var output bytes.Buffer
	s := &consoleStore{Store: &storage.FileStore{}, mirror: newConsoleMirror(&output)}
	c := watchdog.DefaultConfig()
	c.RunsDir = t.TempDir()
	paths, err := s.Begin(c, watchdog.LaunchSpec{}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Log("internal message"); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteOutput(watchdog.Stdout, []byte("partial\x00")); err != nil {
		t.Fatal(err)
	}
	if err := s.WriteOutput(watchdog.Stderr, []byte("stderr\n")); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for _, stream := range []watchdog.Stream{watchdog.Stdout, watchdog.Stderr} {
		wg.Add(1)
		go func(stream watchdog.Stream) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				if err := s.WriteOutput(stream, []byte("chunk\n")); err != nil {
					t.Error(err)
					return
				}
			}
		}(stream)
	}
	wg.Wait()
	if err := s.Finish(watchdog.RunResult{}); err != nil {
		t.Fatal(err)
	}
	if ok, warning := s.mirror.finish(); !ok || warning != "" {
		t.Fatalf("mirror: ok=%v warning=%q", ok, warning)
	}
	if output.String() != "partial\x00stderr\n"+strings.Repeat("chunk\n", 200) {
		t.Fatalf("corrupt console: %q", output.String())
	}
	journal, err := os.ReadFile(paths.Log)
	if err != nil || !bytes.Contains(journal, []byte("[watchdog] internal message\npartial\x00\nstderr\n")) {
		t.Fatalf("journal=%q error=%v", journal, err)
	}
}

type failOnceWriter struct {
	bytes.Buffer
	failed bool
	short  bool
}

func (w *failOnceWriter) Write(data []byte) (int, error) {
	if !w.failed {
		w.failed = true
		if w.short {
			return 0, nil
		}
		return 0, io.ErrClosedPipe
	}
	return w.Buffer.Write(data)
}

// Prevent bytes.Buffer's WriteString method from bypassing Write in fmt/io.
func (w *failOnceWriter) WriteString(data string) (int, error) { return w.Write([]byte(data)) }

func fixtureArgs(t *testing.T, mode, body string) []string {
	t.Helper()
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return []string{mode, "-e", "libfuzzer", "--runs-dir", filepath.Join(dir, "sessions"), "--output", filepath.Join(dir, "corpus"), "--artifacts", filepath.Join(dir, "artifacts"), "--", target}
}

func readFixtureResult(t *testing.T, args []string) watchdog.RunResult {
	t.Helper()
	var runs string
	for i, arg := range args {
		if arg == "--runs-dir" {
			runs = args[i+1]
			break
		}
	}
	files, err := filepath.Glob(filepath.Join(runs, "*", "result.json"))
	if err != nil || len(files) != 1 {
		t.Fatalf("result files=%v error=%v", files, err)
	}
	data, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	var result watchdog.RunResult
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func TestConsoleFailureDoesNotFailPersistedSession(t *testing.T) {
	for _, short := range []bool{false, true} {
		t.Run(map[bool]string{false: "error", true: "short write"}[short], func(t *testing.T) {
			args := fixtureArgs(t, "--verbose", "printf 'first\\n'; printf 'last\\n' >&2")
			stderr := &failOnceWriter{short: short}
			var stdout bytes.Buffer
			if code := run(context.Background(), args, &stdout, stderr); code != 0 {
				t.Fatalf("code=%d", code)
			}
			if !strings.Contains(stderr.String(), "live output stopped") {
				t.Fatalf("missing console error: %s", stderr.String())
			}
			if strings.Contains(stderr.String(), "first\n") || strings.Contains(stderr.String(), "last\n") {
				t.Fatalf("mirror resumed after failure: %s", stderr.String())
			}
			result := readFixtureResult(t, args)
			if result.Reason != watchdog.ReasonProcessExited || result.Outcome != watchdog.OutcomeCompleted || result.Error != "" {
				t.Fatalf("console changed result: %#v", result)
			}
			journal, err := os.ReadFile(result.Files.Log)
			if err != nil || !bytes.Contains(journal, []byte("first\n")) || !bytes.Contains(journal, []byte("last\n")) {
				t.Fatalf("journal=%q error=%v", journal, err)
			}
		})
	}
}

type readyWriter struct {
	bytes.Buffer
	marker string
}

func (w *readyWriter) Write(data []byte) (int, error) {
	n, err := w.Buffer.Write(data)
	if err == nil && strings.Contains(w.String(), "ready") {
		err = os.WriteFile(w.marker, nil, 0o600)
	}
	return n, err
}

func TestVerboseStreamsBeforeTargetExits(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "observed")
	args := fixtureArgs(t, "--verbose", "printf ready; while [ ! -f '"+marker+"' ]; do sleep 0.01; done; printf done >&2")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var stdout bytes.Buffer
	stderr := &readyWriter{marker: marker}
	if code := run(ctx, args, &stdout, stderr); code != 0 {
		t.Fatalf("code=%d stderr=%s", code, stderr.String())
	}
	if stderr.String() != "readydone" {
		t.Fatalf("console=%q", stderr.String())
	}
	if result := readFixtureResult(t, args); result.Outcome != watchdog.OutcomeCompleted {
		t.Fatalf("result=%#v", result)
	}
}

func TestQuietShowsWatchdogFailures(t *testing.T) {
	for _, storageFailure := range []bool{false, true} {
		args := fixtureArgs(t, "--quiet", "exit 0")
		if storageFailure {
			// Use the existing target file as the session root.
			args[4] = args[len(args)-1]
		} else {
			args[len(args)-1] += "-missing"
		}
		var stdout, stderr bytes.Buffer
		if code := run(context.Background(), args, &stdout, &stderr); code != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "[watchdog]") {
			t.Fatalf("code=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
		}
	}
}

func TestConsoleStoreFailureIsNotReportedAsConsoleError(t *testing.T) {
	var output bytes.Buffer
	s := &consoleStore{Store: &storage.FileStore{}, mirror: newConsoleMirror(&output)}
	// An unopened store fails before any console write.
	err := s.WriteOutput(watchdog.Stdout, []byte("target"))
	ok, warning := s.mirror.finish()
	if err == nil || output.Len() != 0 || !ok || warning != "" {
		t.Fatalf("error=%v console=%q ok=%v warning=%q", err, output.String(), ok, warning)
	}
}

func TestMainHandlesClosedConsole(t *testing.T) {
	if os.Getenv("YAFWD_TEST_CLOSED_CONSOLE") == "1" {
		for i, arg := range os.Args {
			if arg == "--" {
				os.Args = append([]string{"yafwd"}, os.Args[i+1:]...)
				main()
			}
		}
		t.Fatal("missing subprocess arguments")
	}
	args := fixtureArgs(t, "--verbose", "printf 'first\\n'; printf 'last\\n' >&2")
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	reader.Close()
	defer writer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := cliCommand(ctx, args)
	cmd.Stderr = writer
	if err := cmd.Run(); err != nil {
		t.Fatalf("closed stderr changed exit: %v", err)
	}
	result := readFixtureResult(t, args)
	if result.Reason != watchdog.ReasonProcessExited || result.Outcome != watchdog.OutcomeCompleted || result.Error != "" {
		t.Fatalf("closed console changed session result: %#v", result)
	}
}

func cliCommand(ctx context.Context, args []string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestMainHandlesClosedConsole$", "--"}, args...)...)
	// Race-instrumented Go programs otherwise sleep for a second on successful exit.
	cmd.Env = append(os.Environ(), "YAFWD_TEST_CLOSED_CONSOLE=1", "GORACE=atexit_sleep_ms=0")
	return cmd
}

func TestMainDoesNotWaitForStalledConsole(t *testing.T) {
	for _, interrupted := range []bool{false, true} {
		t.Run(map[bool]string{false: "deadline", true: "signal"}[interrupted], func(t *testing.T) {
			dir := t.TempDir()
			payload := filepath.Join(dir, "payload")
			const size = 2 * 1024 * 1024
			if err := os.WriteFile(payload, bytes.Repeat([]byte{0}, size), 0600); err != nil {
				t.Fatal(err)
			}
			ready := filepath.Join(dir, "ready")
			args := fixtureArgs(t, "--verbose", "cat '"+payload+"'; touch '"+ready+"'; exec sleep 4")
			timing := []string{"--shutdown-timeout=150ms"}
			if !interrupted {
				timing = append(timing, "--fuzzing-timeout=1s")
			}
			args = append(timing, args...)
			reader, writer, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close() // Deliberately never read the console.
			defer writer.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			cmd := cliCommand(ctx, args)
			cmd.Stderr = writer
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
			until := time.Now().Add(2 * time.Second)
			for {
				if _, err := os.Stat(ready); err == nil {
					break
				}
				if time.Now().After(until) {
					t.Fatal("fixture could not finish writing with a stalled console")
				}
				time.Sleep(10 * time.Millisecond)
			}
			wantExit := 0
			wantReason := watchdog.ReasonFuzzingTimeout
			if interrupted {
				if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
					t.Fatal(err)
				}
				wantExit, wantReason = 143, watchdog.ReasonInterrupted
			}
			err = cmd.Wait()
			if ctx.Err() != nil || cmd.ProcessState.ExitCode() != wantExit {
				t.Fatalf("wait=%v exit=%d, want %d", err, cmd.ProcessState.ExitCode(), wantExit)
			}
			result := readFixtureResult(t, args)
			if result.Reason != wantReason || result.Error != "" {
				t.Fatalf("stalled stderr changed session: %#v", result)
			}
			data, err := os.ReadFile(result.Files.Log)
			if err != nil || bytes.Count(data, []byte{0}) != size {
				t.Fatalf("journal lost fixture output: got %d bytes; err=%v", bytes.Count(data, []byte{0}), err)
			}
		})
	}
}

func TestReportWriteFailureDoesNotRewriteResult(t *testing.T) {
	for _, explicit := range []bool{false, true} {
		flag := "--quiet"
		want := 2
		if !explicit {
			flag, want = "--verbose", 0
		}
		args := fixtureArgs(t, flag, "exit 0")
		if explicit {
			args = append([]string{"--report=json"}, args...)
		}
		var stderr bytes.Buffer
		if code := run(context.Background(), args, &failOnceWriter{}, &stderr); code != want {
			t.Fatalf("exit=%d want %d; diagnostics=%s", code, want, stderr.String())
		}
		if result := readFixtureResult(t, args); result.Outcome != watchdog.OutcomeCompleted || result.Error != "" {
			t.Fatalf("presentation changed persisted result: %#v", result)
		}
	}
}
