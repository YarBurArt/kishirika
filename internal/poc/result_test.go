package poc

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"
)

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func intPtr(value int) *int { return &value }

func TestCrashEvidence(t *testing.T) {
	if got := crashEvidence("all good\nnothing here"); got != nil {
		t.Fatalf("evidence = %v", got)
	}
	if got := crashEvidence("evbug: Connected device"); got != nil {
		t.Fatalf("evbug false positive = %v", got)
	}
	lines := strings.Repeat("BUG: boom\n", 20)
	if got := crashEvidence(lines); len(got) != 12 {
		t.Fatalf("evidence len = %d", len(got))
	}
	for _, pattern := range []string{
		"kernel panic", "Oops: x", "BUG: x", "KASAN: x", "general protection fault", "segfault",
	} {
		if got := crashEvidence(pattern); len(got) == 0 {
			t.Fatalf("pattern %q not detected", pattern)
		}
	}
}

func TestHelpEvidence(t *testing.T) {
	if got := helpEvidence("", "poc"); got != nil {
		t.Fatalf("empty evidence = %v", got)
	}
	if got := helpEvidence("all good", "poc"); got != nil {
		t.Fatalf("false positive = %v", got)
	}
	if got := helpEvidence("usage: ./poc\n  -h, --help  this text", "poc"); len(got) != 2 {
		t.Fatalf("evidence = %v", got)
	}
	if got := helpEvidence("pkexec --version | --help |", "cve-2021-4034"); got != nil {
		t.Fatalf("foreign help = %v", got)
	}
	lines := strings.Repeat("usage: ./poc --help\n", 12)
	if got := helpEvidence(lines, "poc"); len(got) != 8 {
		t.Fatalf("capped evidence = %d", len(got))
	}
}

func TestVulnSignals(t *testing.T) {
	cases := map[string]struct {
		text string
		want string
	}{
		"safe":            {"[VERSION] 7.3.6: PATCHED", "not-vulnerable"},
		"vuln":            {"target is vulnerable", "vulnerable"},
		"not vuln":        {"not vulnerable", "not-vulnerable"},
		"not affected":    {"CPU: Not affected", "not-vulnerable"},
		"unaffected":      {"unaffected", "not-vulnerable"},
		"mitigated":       {"mitigated", "not-vulnerable"},
		"not exploitable": {"not exploitable", "not-vulnerable"},
		"exploit blocked": {"exploit blocked", "not-vulnerable"},
		"not patched":     {"kernel is not patched", "vulnerable"},
		"unpatched":       {"unpatched kernel", "vulnerable"},
		"not mitigated":   {"not mitigated", "vulnerable"},
		"unmitigated":     {"unmitigated", "vulnerable"},
		"exploitable":     {"exploitable", "vulnerable"},
		"exploit worked":  {"exploit worked", "vulnerable"},
		"pwned":           {"pwned", "vulnerable"},
		"root shell":      {"root shell", "vulnerable"},
		"conflict":        {"PATCHED\nVULNERABLE", "inconclusive"},
		"nothing":         {"hello", ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got, evidence := vulnSignals(tc.text)
			if got != tc.want {
				t.Fatalf("verdict = %q, evidence = %v", got, evidence)
			}
			if tc.want == "inconclusive" && len(evidence) != 2 {
				t.Fatalf("conflict evidence = %v", evidence)
			}
		})
	}
	if got, _ := vulnSignals(strings.Repeat("PATCHED\n", 12)); got != "not-vulnerable" {
		t.Fatalf("cap verdict = %q", got)
	}
}

func TestClassify(t *testing.T) {
	cases := map[string]struct {
		out      Outcome
		guest    guestData
		runErr   error
		ctxErr   error
		wantV    string
		wantR    string
		wantVuln string
		wantExit int
	}{
		"crash": {
			out:      Outcome{KernelLog: "Kernel panic - not syncing"},
			guest:    guestData{pocRC: intPtr(0)},
			wantV:    "reproduced",
			wantR:    "kernel-crash",
			wantVuln: "vulnerable",
			wantExit: 0,
		},
		"timeout": {
			out:      Outcome{},
			ctxErr:   context.DeadlineExceeded,
			wantV:    "timeout",
			wantR:    "timeout",
			wantVuln: "inconclusive",
			wantExit: -1,
		},
		"vm error": {
			out:      Outcome{Stderr: "boom"},
			runErr:   errors.New("boom"),
			wantV:    "infra-error",
			wantR:    "vm-error",
			wantVuln: "inconclusive",
			wantExit: -1,
		},
		"privdrop failed": {
			guest:    guestData{sawStart: true, runUID: "0", buildRC: intPtr(0)},
			wantV:    "infra-error",
			wantR:    "privdrop-failed",
			wantVuln: "inconclusive",
			wantExit: -1,
		},
		"boot failed": {
			out:      Outcome{Stderr: "vng said no"},
			runErr:   &exec.ExitError{},
			wantV:    "infra-error",
			wantR:    "boot-failed",
			wantVuln: "inconclusive",
			wantExit: -1,
		},
		"exit after start": {
			guest:    guestData{sawStart: true, buildRC: intPtr(0), pocLog: "gone"},
			runErr:   &exec.ExitError{},
			wantV:    "reproduced",
			wantR:    "kernel-crash",
			wantVuln: "vulnerable",
			wantExit: -1,
		},
		"build failed": {
			guest:    guestData{sawStart: true, buildRC: intPtr(2), buildLog: "cc: error"},
			wantV:    "failed",
			wantR:    "build-failed",
			wantVuln: "inconclusive",
			wantExit: 2,
		},
		"no binary": {
			guest:    guestData{sawStart: true, buildRC: intPtr(0), noBinary: true},
			wantV:    "failed",
			wantR:    "no-binary",
			wantVuln: "inconclusive",
			wantExit: 127,
		},
		"missing result": {
			guest:    guestData{sawStart: true, buildRC: intPtr(0)},
			wantV:    "reproduced",
			wantR:    "kernel-crash",
			wantVuln: "vulnerable",
			wantExit: -1,
		},
		"help without args": {
			out:      Outcome{PoCName: "poc"},
			guest:    guestData{sawStart: true, buildRC: intPtr(0), resultRC: intPtr(2), pocLog: "Usage: ./poc [options]\n  -h, --help  show this help"},
			wantV:    "failed",
			wantR:    "incorrect-params",
			wantVuln: "inconclusive",
			wantExit: 2,
		},
		"help with args": {
			out:      Outcome{POCArgs: "--count 4", PoCName: "poc"},
			guest:    guestData{sawStart: true, buildRC: intPtr(0), resultRC: intPtr(2), pocLog: "Usage: ./poc\n  -h, --help  show this help"},
			wantV:    "failed",
			wantR:    "incorrect-params",
			wantVuln: "inconclusive",
			wantExit: 2,
		},
		"help on stderr": {
			out:      Outcome{Stderr: "Usage: ./poc\n  -h, --help  show this help", PoCName: "poc"},
			guest:    guestData{sawStart: true, buildRC: intPtr(0), resultRC: intPtr(2)},
			wantV:    "failed",
			wantR:    "incorrect-params",
			wantVuln: "inconclusive",
			wantExit: 2,
		},
		"help exit zero": {
			out:      Outcome{PoCName: "poc"},
			guest:    guestData{sawStart: true, buildRC: intPtr(0), resultRC: intPtr(0), pocLog: "Usage: ./poc\n  -h, --help  show this help"},
			wantV:    "failed",
			wantR:    "incorrect-params",
			wantVuln: "inconclusive",
			wantExit: 0,
		},
		"filesystem changed": {
			guest:    guestData{sawStart: true, buildRC: intPtr(0), resultRC: intPtr(2), fsChanged: []string{"/etc/passwd"}},
			wantV:    "reproduced",
			wantR:    "fs-changed",
			wantVuln: "vulnerable",
			wantExit: 2,
		},
		"post root proof": {
			guest:    guestData{sawStart: true, buildRC: intPtr(0), resultRC: intPtr(0), postRoot: true},
			wantV:    "reproduced",
			wantR:    "root-proof",
			wantVuln: "vulnerable",
			wantExit: 0,
		},
		"pkexec failed": {
			out:      Outcome{PoCName: "cve-2021-4034"},
			guest:    guestData{sawStart: true, buildRC: intPtr(0), resultRC: intPtr(0), pocLog: "pkexec --version | --help |\nSee the pkexec manual"},
			wantV:    "ran-clean",
			wantR:    "exit-zero",
			wantVuln: "not-vulnerable",
			wantExit: 0,
		},
		"clean says patched": {
			guest:    guestData{sawStart: true, buildRC: intPtr(0), resultRC: intPtr(0), pocLog: "[VERSION] 7.3.6: PATCHED"},
			wantV:    "ran-clean",
			wantR:    "exit-zero",
			wantVuln: "not-vulnerable",
			wantExit: 0,
		},
		"clean says vulnerable": {
			guest:    guestData{sawStart: true, buildRC: intPtr(0), resultRC: intPtr(0), pocLog: "target is VULNERABLE"},
			wantV:    "ran-clean",
			wantR:    "exit-zero",
			wantVuln: "vulnerable",
			wantExit: 0,
		},
		"conflicting signals": {
			guest:    guestData{sawStart: true, buildRC: intPtr(0), resultRC: intPtr(0), pocLog: "PATCHED\nVULNERABLE"},
			wantV:    "ran-clean",
			wantR:    "exit-zero",
			wantVuln: "inconclusive",
			wantExit: 0,
		},
		"clean": {
			guest:    guestData{sawStart: true, buildRC: intPtr(0), resultRC: intPtr(0)},
			wantV:    "ran-clean",
			wantR:    "exit-zero",
			wantVuln: "inconclusive",
			wantExit: 0,
		},
		"poc failed": {
			guest:    guestData{sawStart: true, buildRC: intPtr(0), resultRC: intPtr(1), pocLog: "oops"},
			wantV:    "failed",
			wantR:    "poc-failed",
			wantVuln: "inconclusive",
			wantExit: 1,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := classify(tc.out, tc.guest, tc.runErr, tc.ctxErr)
			if got.Verdict != tc.wantV || got.Reason != tc.wantR || got.Vulnerability != tc.wantVuln || got.ExitCode != tc.wantExit {
				t.Fatalf("outcome = %+v, want %s/%s/%s/%d", got, tc.wantV, tc.wantR, tc.wantVuln, tc.wantExit)
			}
		})
	}
}

func TestHelpers(t *testing.T) {
	if isExitError(errors.New("x")) {
		t.Fatal("plain error is an exit error")
	}
	if !isExitError(&exec.ExitError{}) {
		t.Fatal("exit error not detected")
	}
	if firstInt(nil, nil) != -1 || firstInt(nil, intPtr(7)) != 7 {
		t.Fatal("firstInt is wrong")
	}
	if tail("", 3) != nil || len(tail("a\nb", 5)) != 2 || len(tail("a\nb\nc", 2)) != 2 {
		t.Fatal("tail is wrong")
	}
	if tailBytes(nil, 3) != nil || tailBytes([]byte("a"), 0) != nil ||
		len(tailBytes([]byte("a\nb"), 5)) != 2 || len(tailBytes([]byte("a\nb\nc"), 2)) != 2 {
		t.Fatal("tailBytes is wrong")
	}
	if valueOr("", "fallback") != "fallback" || valueOr("x", "fallback") != "x" {
		t.Fatal("valueOr is wrong")
	}
}

func TestText(t *testing.T) {
	out := Outcome{
		Source:        "repo",
		Verdict:       "failed",
		Reason:        "build-failed",
		Detail:        "no build",
		ExitCode:      2,
		DurationMS:    12,
		BuildCommand:  "make",
		POCArgs:       "--count 4",
		Vulnerability: "inconclusive",
		Signal:        []string{"[VERSION] 7.3.6: PATCHED", "second signal"},
		Host:          Snapshot{Kernel: "6.1"},
		Guest:         Snapshot{Kernel: "6.1"},
		Diff: &ParamDiff{
			Cmdline: []Change{{Key: "virtme_x", Guest: "1", Expected: true}, {Key: "kptr", Host: "1", Guest: "2"}},
			Sysctl:  []Change{{Key: "vm.swappiness", Host: "10", Guest: "60"}},
		},
		Evidence: []string{"cc: error"},
	}
	var buf bytes.Buffer
	if err := Text(&buf, out); err != nil {
		t.Fatal(err)
	}
	got := buf.String()
	for _, want := range []string{"poc: repo", "vulnerability: inconclusive", "signal: [VERSION] 7.3.6: PATCHED", "second signal", "run: failed (build-failed)", "why: no build", "poc args: --count 4", "param diff: 2 unexpected, 1 expected", "cmdline kptr", "sysctl vm.swappiness", "cc: error"} {
		if !strings.Contains(got, want) {
			t.Fatalf("text missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "virtme_x") {
		t.Fatalf("expected VM-only change leaked:\n%s", got)
	}

	var empty bytes.Buffer
	if err := Text(&empty, Outcome{Source: "x", Verdict: "ran-clean", Reason: "exit-zero"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(empty.String(), "guest kernel: not reached") {
		t.Fatalf("text = %s", empty.String())
	}
	if err := Text(failingWriter{}, out); err == nil {
		t.Fatal("expected text write error")
	}
}

func TestJSON(t *testing.T) {
	out := Outcome{
		Source:   "repo",
		Verdict:  "ran-clean",
		Reason:   "exit-zero",
		BuildLog: strings.Repeat("line\n", tailLines+5),
		PoCLog:   "done",
	}
	var buf bytes.Buffer
	if err := JSON(&buf, out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"verdict": "ran-clean"`) {
		t.Fatalf("json = %s", buf.String())
	}
	if err := JSON(failingWriter{}, out); err == nil {
		t.Fatal("expected json write error")
	}
}

func TestCappedAndMarshalLog(t *testing.T) {
	out := Outcome{
		BuildLog: strings.Repeat("b\n", tailLines+1),
		PoCLog:   strings.Repeat("p\n", tailLines+1),
	}
	cappedOut := capped(out)
	if strings.Count(cappedOut.BuildLog, "\n") != tailLines-1 {
		t.Fatalf("build log lines = %d", strings.Count(cappedOut.BuildLog, "\n"))
	}
	var buf bytes.Buffer
	if err := writeLog(&buf, out); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(buf.Bytes(), []byte(`"build_log"`)) {
		t.Fatalf("log = %s", buf.Bytes())
	}
}
