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
		if err := writeBounded(stdout, help.Bytes()); err != nil {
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
		store.mirror = newConsoleMirror(stderr)
	}
	runner := watchdog.Runner{Driver: &libfuzzer.Driver{}, Store: store}
	result, err := runner.Run(ctx, options.RunConfig)
	stderrReady, warning := true, ""
	if store.mirror != nil {
		stderrReady, warning = store.mirror.finish()
	}
	if result.Files.Directory != "" && options.ReportFormat != cli.ReportNone {
		if reportErr := writeReport(stdout, options.ReportFormat, result); reportErr != nil {
			if options.ReportExplicit {
				err = errors.Join(err, fmt.Errorf("write requested %s report: %w", options.ReportFormat, reportErr))
			} else {
				if warning != "" {
					warning += "\n"
				}
				warning += fmt.Sprintf("could not write summary: %v; records: %s", reportErr, result.Files.Directory)
			}
		}
	}
	if err != nil {
		if warning != "" {
			warning += "\n"
		}
		warning += err.Error()
	}
	if stderrReady && warning != "" {
		diagnostic(stderr, warning)
	}
	if err != nil {
		return 2
	}
	return exitCode(result)
}

func writeReport(stdout io.Writer, format cli.ReportFormat, result watchdog.RunResult) error {
	if format == cli.ReportJSON {
		// The persisted record is authoritative, including storage errors noted
		// while finalizing. Never emit a substitute record if it is missing.
		data, err := os.ReadFile(result.Files.Result)
		if err != nil {
			return err
		}
		return writeBounded(stdout, data)
	}
	var text bytes.Buffer
	if err := report(&text, result); err != nil {
		return err
	}
	fmt.Fprintln(&text, "Session records:", result.Files.Directory)
	return writeBounded(stdout, text.Bytes())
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
	var text bytes.Buffer
	for _, line := range strings.Split(strings.TrimSuffix(message, "\n"), "\n") {
		fmt.Fprintln(&text, "[watchdog]", line)
	}
	_ = writeBounded(w, text.Bytes())
}
