//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/yafuzzer/yafuzzer-watchdog/internal/cli"
	"github.com/yafuzzer/yafuzzer-watchdog/internal/driver/libfuzzer"
	"github.com/yafuzzer/yafuzzer-watchdog/internal/storage"
	"github.com/yafuzzer/yafuzzer-watchdog/internal/watchdog"
)

func main() { os.Exit(mainCode()) }

func mainCode() int {
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	// Receive SIGPIPE so a closed console is returned as a write error rather
	// than terminating the watchdog before it can persist the session.
	pipeSignals := make(chan os.Signal, 1)
	signal.Notify(pipeSignals, syscall.SIGPIPE)
	defer signal.Stop(pipeSignals)
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(signals)
	go func() {
		select {
		case sig := <-signals:
			cancel(&watchdog.SignalError{Signal: sig})
		case <-ctx.Done():
		}
	}()
	return run(ctx, os.Args[1:], os.Stdout, os.Stderr)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	// The flag package also prints usage on argument errors. Keep that separate
	// from explicit help so invalid invocations do not write to stdout.
	var help bytes.Buffer
	options, err := cli.Parse(args, &help)
	if errors.Is(err, flag.ErrHelp) {
		if _, err := io.Copy(stdout, &help); err != nil {
			diagnostic(stderr, "Write help: "+err.Error())
			return 2
		}
		return 0
	}
	if err != nil {
		diagnostic(stderr, err.Error())
		return 2
	}
	store := &consoleStore{Store: &storage.FileStore{}}
	if options.OutputMode == cli.Verbose {
		store.console = stderr
	}
	runner := watchdog.Runner{Driver: &libfuzzer.Driver{}, Store: store}
	result, err := runner.Run(ctx, options.RunConfig)
	if result.Files.Directory != "" && options.OutputMode != cli.Quiet {
		if reportErr := report(stdout, result); reportErr != nil {
			err = errors.Join(err, fmt.Errorf("write report: %w", reportErr))
		} else {
			path := "Session records: " + result.Files.Directory + "\n"
			n, pathErr := io.WriteString(stdout, path)
			if pathErr == nil && n != len(path) {
				pathErr = io.ErrShortWrite
			}
			if pathErr != nil {
				err = errors.Join(err, fmt.Errorf("write session path: %w", pathErr))
			}
		}
	}
	err = errors.Join(err, store.consoleError())
	if err != nil {
		diagnostic(stderr, err.Error())
		return 2
	}
	return exitCode(result)
}

func exitCode(result watchdog.RunResult) int {
	if result.Reason == watchdog.ReasonInterrupted {
		if result.StopSignal == "SIGINT" {
			return 130
		}
		return 143
	}
	if result.Reason == watchdog.ReasonFuzzingTimeout || result.Reason == watchdog.ReasonNoProgress {
		return 0
	}
	if result.Outcome != watchdog.OutcomeCompleted {
		return 1
	}
	return 0
}

func diagnostic(w io.Writer, message string) {
	for _, line := range strings.Split(strings.TrimSuffix(message, "\n"), "\n") {
		fmt.Fprintln(w, "[watchdog]", line)
	}
}
