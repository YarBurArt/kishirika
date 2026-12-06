package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/YarBurArt/kishirika/internal/host"
	"github.com/YarBurArt/kishirika/internal/poc"
)

// Whole CLI path on a live host: the profile splits the run across host info,
// the checks and the report.
func BenchmarkRun(b *testing.B) {
	cases := []struct {
		name string
		args []string
	}{
		{"text", []string{"--verbose"}},
		{"json", []string{"--json"}},
	}

	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			linux := host.NewLinux()
			b.ReportAllocs()

			for b.Loop() {
				if code := runWith(tc.args, io.Discard, io.Discard, linux); code > exitFindings {
					b.Fatalf("exit %d", code)
				}
			}
		})
	}
}

func stubRunner(out poc.Outcome, err error) pocRunner {
	return func(context.Context, poc.Options) (poc.Outcome, error) { return out, err }
}

func TestRunPocVerdicts(t *testing.T) {
	cases := map[string]struct {
		verdict string
		want    int
	}{
		"ran clean":   {"ran-clean", exitClean},
		"reproduced":  {"reproduced", exitFindings},
		"failed":      {"failed", exitFindings},
		"unsupported": {"unsupported", exitUnsupported},
		"timeout":     {"timeout", exitUsage},
		"infra":       {"infra-error", exitUsage},
		"empty":       {"", exitUsage},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := runWithPoc([]string{"--run-poc", "src"}, &stdout, &stderr, &host.Linux{}, stubRunner(poc.Outcome{Verdict: tc.verdict}, nil))
			if code != tc.want {
				t.Fatalf("exit = %d, want %d (stderr %q)", code, tc.want, stderr.String())
			}
			if !strings.Contains(stdout.String(), "poc: ") {
				t.Fatalf("stdout = %q", stdout.String())
			}
		})
	}
}

func TestRunPocVulnerabilityExit(t *testing.T) {
	cases := map[string]struct {
		vulnerability string
		want          int
	}{
		"vulnerable":     {"vulnerable", exitFindings},
		"not vulnerable": {"not-vulnerable", exitClean},
		"inconclusive":   {"inconclusive", exitUsage},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := runWithPoc([]string{"--run-poc", "src"}, &stdout, &stderr, &host.Linux{}, stubRunner(poc.Outcome{Verdict: "ran-clean", Vulnerability: tc.vulnerability}, nil))
			if code != tc.want {
				t.Fatalf("exit = %d, want %d", code, tc.want)
			}
		})
	}
}

func TestRunPocJSON(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := runWithPoc([]string{"--run-poc", "src", "--json"}, &stdout, &stderr, &host.Linux{}, stubRunner(poc.Outcome{Verdict: "ran-clean"}, nil))
	if code != exitClean {
		t.Fatalf("exit = %d", code)
	}
	if !strings.Contains(stdout.String(), `"verdict": "ran-clean"`) {
		t.Fatalf("stdout = %q", stdout.String())
	}
}

func TestRunPocOptions(t *testing.T) {
	var got poc.Options
	runner := func(_ context.Context, o poc.Options) (poc.Outcome, error) {
		got = o
		return poc.Outcome{Verdict: "ran-clean"}, nil
	}
	var stdout, stderr bytes.Buffer
	code := runWithPoc([]string{"--run-poc", "https://example.com/repo", "--poc-args", "--count 4", "--poc-kernel", "v5.11", "--poc-log", "out.json"}, &stdout, &stderr, &host.Linux{}, runner)
	if code != exitClean {
		t.Fatalf("exit = %d", code)
	}
	if got.Source != "https://example.com/repo" || got.Args != "--count 4" || got.Kernel != "v5.11" || got.LogPath != "out.json" || got.Linux == nil {
		t.Fatalf("options = %+v", got)
	}
	if !strings.Contains(stderr.String(), "full log: out.json") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestRunPocShortFlag(t *testing.T) {
	var got poc.Options
	var stdout, stderr bytes.Buffer
	code := runWithPoc([]string{"-r", "src"}, &stdout, &stderr, &host.Linux{}, func(_ context.Context, o poc.Options) (poc.Outcome, error) {
		got = o
		return poc.Outcome{Verdict: "ran-clean"}, nil
	})
	if code != exitClean || got.Source != "src" {
		t.Fatalf("exit = %d, options = %+v", code, got)
	}
}

func TestRunPocUsageAndErrors(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := runWithPoc([]string{"--poc-log", "x"}, &stdout, &stderr, &host.Linux{}, stubRunner(poc.Outcome{}, nil)); code != exitUsage {
		t.Fatalf("--poc-log alone exit = %d", code)
	}
	if !strings.Contains(stderr.String(), "need --run-poc") {
		t.Fatalf("stderr = %q", stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := runWithPoc([]string{"--poc-args", "--count 4"}, &stdout, &stderr, &host.Linux{}, stubRunner(poc.Outcome{}, nil)); code != exitUsage {
		t.Fatalf("--poc-args alone exit = %d", code)
	}
	stdout.Reset()
	stderr.Reset()
	if code := runWithPoc([]string{"--run-poc", "src", "--poc-args", "a\nb"}, &stdout, &stderr, &host.Linux{}, stubRunner(poc.Outcome{}, nil)); code != exitUsage {
		t.Fatalf("newline args exit = %d", code)
	}
	if !strings.Contains(stderr.String(), "single line") {
		t.Fatalf("stderr = %q", stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := runWithPoc([]string{"--poc-kernel", "v5.11"}, &stdout, &stderr, &host.Linux{}, stubRunner(poc.Outcome{}, nil)); code != exitUsage {
		t.Fatalf("--poc-kernel alone exit = %d", code)
	}
	stdout.Reset()
	stderr.Reset()
	if code := runWithPoc([]string{"--run-poc", "src"}, &stdout, &stderr, &host.Linux{}, stubRunner(poc.Outcome{}, errors.New("runner failed"))); code != exitUsage {
		t.Fatalf("runner error exit = %d", code)
	}
	if !strings.Contains(stderr.String(), "runner failed") {
		t.Fatalf("stderr = %q", stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := runWithPoc([]string{"--run-poc", "src"}, failingWriter{}, &stderr, &host.Linux{}, stubRunner(poc.Outcome{Verdict: "ran-clean"}, nil)); code != exitUsage {
		t.Fatalf("render error exit = %d", code)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestUsageMentionsPoc(t *testing.T) {
	var buf bytes.Buffer
	usage(&buf)
	for _, want := range []string{"--run-poc", "--poc-args", "--poc-kernel", "--poc-log"} {
		if !strings.Contains(buf.String(), want) {
			t.Fatalf("usage missing %q", want)
		}
	}
}
