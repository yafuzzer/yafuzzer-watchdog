//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/yafuzzer/yafuzzer-watchdog/internal/watchdog"
)

func TestStandaloneCLIEndToEnd(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mode    string
		format  string
		finding bool
	}{
		{"normal completed", "", "", false},
		{"normal finding", "", "", true},
		{"quiet completed", "--quiet", "", false},
		{"quiet finding", "--quiet", "", true},
		{"verbose completed", "--verbose", "", false},
		{"verbose finding", "--verbose", "", true},
		{"ci completed", "--quiet", "json", false},
		{"ci finding", "--quiet", "json", true},
		{"verbose with json", "--verbose", "json", false},
		{"quiet explicit text", "--quiet", "text", false},
		{"normal without report", "", "none", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			shell, err := exec.LookPath("sh")
			if err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(dir, "fuzz target")
			body := "#!" + shell + "\n" +
				"printf '%s\\n' \"$@\"\n" +
				"printf '#2 INITED cov: 2 ft: 3 corp: 1/1b\\n#10 NEW cov: 3 ft: 4\\n' >&2\n"
			if tc.finding {
				body += "for arg do\n case \"$arg\" in -artifact_prefix=*) prefix=${arg#-artifact_prefix=} ;; esac\ndone\n" +
					"printf 'crashing input' > \"${prefix}crash-test\"\n" +
					"printf 'ERROR: libFuzzer: deadly signal\\nTest unit written to %scrash-test\\n' \"$prefix\" >&2\nexit 77\n"
			}
			if err := os.WriteFile(target, []byte(body), 0o700); err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			args := []string{"-e", "libfuzzer", "--runs-dir", filepath.Join(dir, "runs"), "--output", filepath.Join(dir, "new corpus"), "--artifacts", filepath.Join(dir, "artifacts")}
			if tc.mode != "" {
				args = append(args, tc.mode)
			}
			if tc.format != "" {
				args = append(args, "--report="+tc.format)
			}
			args = append(args, "--", target, "-dict=literal $HOME words")
			cmd := cliCommand(ctx, args)
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err = cmd.Run()
			if cmd.ProcessState == nil || ctx.Err() != nil {
				t.Fatalf("CLI failed to run: %v (context: %v)", err, ctx.Err())
			}
			code := cmd.ProcessState.ExitCode()
			wantCode := 0
			if tc.finding {
				wantCode = 1
			}
			if code != wantCode {
				t.Fatalf("exit=%d: %s", code, stderr.String())
			}
			var result watchdog.RunResult
			records, _ := filepath.Glob(filepath.Join(dir, "runs", "*", "result.json"))
			if len(records) != 1 {
				t.Fatalf("missing result: %s", stderr.String())
			}
			data, _ := os.ReadFile(records[0])
			if tc.format == "json" {
				if !json.Valid(stdout.Bytes()) || !bytes.Equal(stdout.Bytes(), data) {
					t.Fatalf("stdout must match saved JSON: %s", stdout.String())
				}
			} else if tc.format == "none" || (tc.mode == "--quiet" && tc.format == "") {
				if stdout.Len() != 0 {
					t.Fatalf("quiet stdout: %s", stdout.String())
				}
			} else if !strings.Contains(stdout.String(), "Fuzzing session result") || !strings.Contains(stdout.String(), "Session records: ") {
				t.Fatalf("expected report and session path: %s", stdout.String())
			}
			if tc.mode == "--verbose" {
				for _, text := range []string{"-dict=literal $HOME words\n", "#2 INITED cov: 2", "#10 NEW cov: 3"} {
					if !strings.Contains(stderr.String(), text) {
						t.Fatalf("missing target output %q: %s", text, stderr.String())
					}
				}
				if strings.Contains(stderr.String(), "[watchdog]") {
					t.Fatalf("journal messages leaked: %s", stderr.String())
				}
			} else if stderr.Len() != 0 {
				t.Fatalf("unexpected stderr: %s", stderr.String())
			}
			if err := json.Unmarshal(data, &result); err != nil {
				t.Fatalf("invalid result: %s / %v", stdout.String(), err)
			}
			log, err := os.ReadFile(result.Files.Log)
			if err != nil || !strings.Contains(string(log), "-dict=literal $HOME words\n") {
				t.Fatalf("command arguments were expanded: %q / %v", log, err)
			}
			if result.Statistics.Metrics["libfuzzer.coverage"] != 3 || result.OutputDir != filepath.Join(dir, "new corpus") {
				t.Fatalf("unexpected result: %#v", result)
			}
			if tc.finding {
				if _, err := os.Stat(filepath.Join(result.ArtifactsDir, "crash-test")); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestHelpAndInvalidInputExitCodes(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"--quiet", "--help"}, {"--verbose", "--quiet", "--help"}} {
		var stdout, stderr bytes.Buffer
		if got := run(context.Background(), args, &stdout, &stderr); got != 0 || !strings.Contains(stdout.String(), "Usage:") || stderr.Len() != 0 {
			t.Fatalf("help: exit=%d, stdout=%s, stderr=%s", got, stdout.String(), stderr.String())
		}
	}
	for _, args := range [][]string{
		{"--quiet", "--engine=afl", "--", "target"},
		{"--quiet", "--unknown"},
		{"--report=bad", "-e", "libfuzzer", "--", "target"},
		{"--report=", "-e", "libfuzzer", "--", "target"},
		{"--quiet", "--verbose", "-e", "libfuzzer", "--", "target"},
	} {
		var stdout, stderr bytes.Buffer
		if got := run(context.Background(), args, &stdout, &stderr); got != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "[watchdog]") {
			t.Fatalf("invalid input: exit=%d, stdout=%s, stderr=%s", got, stdout.String(), stderr.String())
		}
	}
}

func TestInterruptedAndLimitedRunExitCodes(t *testing.T) {
	for _, tc := range []struct {
		result watchdog.RunResult
		want   int
	}{
		{watchdog.RunResult{Reason: watchdog.ReasonInterrupted, StopSignal: "SIGINT"}, 130},
		{watchdog.RunResult{Reason: watchdog.ReasonInterrupted, StopSignal: "SIGTERM"}, 143},
		{watchdog.RunResult{Reason: watchdog.ReasonFuzzingTimeout, Outcome: watchdog.OutcomeSignaled}, 0},
		{watchdog.RunResult{Reason: watchdog.ReasonNoProgress, Outcome: watchdog.OutcomeTargetError}, 0},
	} {
		if got := exitCode(tc.result); got != tc.want {
			t.Errorf("exit=%d, want=%d for %#v", got, tc.want, tc.result)
		}
	}
}
