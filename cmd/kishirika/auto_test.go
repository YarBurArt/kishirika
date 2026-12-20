package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/YarBurArt/kishirika/internal/autocheck"
	"github.com/YarBurArt/kishirika/internal/check"
	"github.com/YarBurArt/kishirika/internal/host"
	"github.com/YarBurArt/kishirika/internal/intel"
	"github.com/YarBurArt/kishirika/internal/poc"
)

type fakeIntel struct{ result intel.Result }

func (f fakeIntel) Lookup(context.Context, string, intel.NVDFunc) (intel.Result, error) {
	return f.result, nil
}

func (f fakeIntel) PoCs(context.Context, string) ([]intel.PoC, error) { return nil, nil }

func autoLinux(t *testing.T) *host.Linux {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "kernel"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "kernel", "osrelease"), []byte("6.8.0-45-generic\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &host.Linux{SysctlRoot: root}
}

func TestAutoCheckEndToEnd(t *testing.T) {
	score := 7.8
	fi := fakeIntel{result: intel.Result{Kernel: "6.8.0", KEVKernel: 3, KEVMatched: 1, CVEs: []intel.CVE{
		{ID: "CVE-2024-1086", Severity: check.High, CVSS: &score, InKEV: true},
	}}}
	var stdout, stderr bytes.Buffer
	code := runWithDeps([]string{"-a"}, &stdout, &stderr, autoLinux(t), deps{intel: fi})
	if code != exitFindings {
		t.Fatalf("exit = %d (stderr %q)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "CVE-2024-1086") || !strings.Contains(stdout.String(), "[KEV]") {
		t.Fatalf("stdout = %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "[auto] OSV: 1 CVEs affect 6.8.0") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestAutoCheckConflicts(t *testing.T) {
	cases := [][]string{
		{"-a", "-r", "x"},
		{"-a", "-c"},
		{"-a", "--family", "sysctl"},
		{"-a", "--poc-log", "x"},
		{"-t", "-a"},
		{"-t", "--min-severity", "high"},
		{"-t", "--family", "sysctl"},
		{"-t", "-v"},
		{"--min-severity", "bogus"},
		{"--family", "bogus"},
	}
	for _, args := range cases {
		var stdout, stderr bytes.Buffer
		if code := runWithDeps(args, &stdout, &stderr, autoLinux(t), deps{}); code != exitUsage {
			t.Fatalf("%v exit = %d, want %d", args, code, exitUsage)
		}
	}
}

func keyMsg(s string) tea.KeyMsg {
	switch s {
	case "enter":
		return tea.KeyMsg{Type: tea.KeyEnter}
	case "tab":
		return tea.KeyMsg{Type: tea.KeyTab}
	case "up":
		return tea.KeyMsg{Type: tea.KeyUp}
	case "down":
		return tea.KeyMsg{Type: tea.KeyDown}
	case "right":
		return tea.KeyMsg{Type: tea.KeyRight}
	case "left":
		return tea.KeyMsg{Type: tea.KeyLeft}
	case "space":
		return tea.KeyMsg{Type: tea.KeySpace}
	case "esc":
		return tea.KeyMsg{Type: tea.KeyEscape}
	case "ctrl+c":
		return tea.KeyMsg{Type: tea.KeyCtrlC}
	case "pgup":
		return tea.KeyMsg{Type: tea.KeyPgUp}
	case "pgdown":
		return tea.KeyMsg{Type: tea.KeyPgDown}
	}
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(s)}
}

func asModel(m tea.Model) tuiModel { return m.(tuiModel) }

func press(m tuiModel, keys ...string) tuiModel {
	for _, k := range keys {
		next, _ := m.Update(keyMsg(k))
		m = asModel(next)
	}
	return m
}

func loadedModel(t *testing.T, d deps) tuiModel {
	t.Helper()
	m := initialModel(autoLinux(t), d)
	res := check.Result{Families: []check.Family{{Name: "sysctl", Ran: true, Findings: []check.Finding{
		{Family: "sysctl", Key: "kernel.low_thing", Status: check.Fail, Severity: check.Low, Expect: "0", Actual: "1", Rationale: "low rationale text"},
		{Family: "sysctl", Key: "kernel.bad_thing", Status: check.Fail, Severity: check.Critical, Expect: "0", Actual: "1", Rationale: "critical rationale text"},
	}}}}
	next, _ := m.Update(hardDoneMsg{res: res, info: host.Info{Hostname: "testhost", Kernel: "6.8.0-45-generic"}})
	return asModel(next)
}

func TestTUIHardeningDashboard(t *testing.T) {
	m := loadedModel(t, deps{})
	view := m.View()
	for _, want := range []string{"sysctl 0 pass", "kernel.bad_thing", "critical rationale text", "testhost"} {
		if !strings.Contains(view, want) {
			t.Fatalf("view missing %q:\n%s", want, view)
		}
	}
	// Critical sorts first; down moves to the low finding's details.
	m = press(m, "down")
	if !strings.Contains(m.View(), "low rationale text") {
		t.Fatalf("detail after down:\n%s", m.View())
	}
	// Severity filter hides the low finding.
	m2 := press(m, "3", "right", "right", "right", "right", "1", "up")
	if got := len(m2.visibleFindings()); got != 1 {
		t.Fatalf("visible after severity=critical filter = %d, want 1", got)
	}
}

func TestTUIFiltersTab(t *testing.T) {
	m := loadedModel(t, deps{})
	m = press(m, "3", "down", "space") // toggle sysctl off
	if m.famSysctl {
		t.Fatal("sysctl family should be toggled off")
	}
	if len(m.visibleFindings()) != 0 {
		t.Fatalf("visible = %d, want 0 with sysctl off", len(m.visibleFindings()))
	}
	m = press(m, "down", "down", "enter") // verbose on
	if !m.verbose {
		t.Fatal("verbose should be on")
	}
}

func TestTUIAutoDashboard(t *testing.T) {
	fi := fakeIntel{result: intel.Result{Kernel: "6.8.0", KEVKernel: 2, KEVMatched: 1, CVEs: []intel.CVE{
		{ID: "CVE-2024-1086", Severity: check.High, Description: "a nasty kernel flaw", InKEV: true, ExploitRefs: []string{"https://github.com/x/CVE-2024-1086"}},
	}}}
	d := deps{intel: fi, pocRun: func(context.Context, poc.Options) (poc.Outcome, error) {
		return poc.Outcome{Verdict: "ran-clean", Vulnerability: "not-vulnerable"}, nil
	}}
	m := loadedModel(t, d)
	m = press(m, "2")
	next, cmd := m.Update(keyMsg("enter"))
	m = asModel(next)
	if !m.autoRunning || cmd == nil {
		t.Fatalf("enter should start auto-check: running=%v cmd=%v", m.autoRunning, cmd)
	}
	// Execute the batch; find the autoDoneMsg among sub-commands.
	batch, ok := cmd().(tea.BatchMsg)
	if !ok {
		t.Fatalf("expected BatchMsg, got %T", cmd())
	}
	var done *autoDoneMsg
	for _, sub := range batch {
		if sub == nil {
			continue
		}
		if msg, isDone := sub().(autoDoneMsg); isDone {
			cp := msg
			done = &cp
		}
	}
	if done == nil {
		t.Fatal("no autoDoneMsg from batch")
	}
	next, _ = m.Update(*done)
	m = asModel(next)
	view := m.View()
	for _, want := range []string{"CVE-2024-1086", "a nasty kernel flaw", "KEV"} {
		if !strings.Contains(view, want) {
			t.Fatalf("auto view missing %q:\n%s", want, view)
		}
	}
}

func TestTUIProgramSmoke(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := runTUI(strings.NewReader("\x03"), &out, &errBuf, autoLinux(t), deps{})
	if code != exitClean {
		t.Fatalf("exit = %d stderr=%q", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Hardening") {
		t.Fatalf("program output missing tabs: %q", out.String())
	}
}

func TestAutoCheckReportFile(t *testing.T) {
	fi := fakeIntel{result: intel.Result{Kernel: "6.8.0", CVEs: []intel.CVE{{ID: "CVE-1", Severity: check.Low}}}}
	path := filepath.Join(t.TempDir(), "report.txt")
	var stdout, stderr bytes.Buffer
	code := runWithDeps([]string{"-a", "-o", path}, &stdout, &stderr, autoLinux(t), deps{intel: fi})
	if code != exitClean {
		t.Fatalf("exit = %d stderr=%q", code, stderr.String())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "CVE-1") {
		t.Fatalf("report file = %q", string(data))
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o, want 0600", info.Mode().Perm())
	}
}

func TestUsageMentionsAuto(t *testing.T) {
	var buf bytes.Buffer
	usage(&buf)
	for _, want := range []string{"--auto-check", "--tui", "--report", "--min-severity", "--family"} {
		if !strings.Contains(buf.String(), want) {
			t.Fatalf("usage missing %q", want)
		}
	}
}

