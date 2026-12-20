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

func TestTUIAutoScrollAndWheel(t *testing.T) {
	m := loadedModel(t, deps{})
	rep := autocheck.Report{Kernel: "6.8.0"}
	for i := range 60 {
		rep.CVEs = append(rep.CVEs, intel.CVE{
			ID:          fmt.Sprintf("CVE-2024-%04d", i),
			Severity:    check.High,
			ExploitRefs: []string{"https://github.com/x/y"},
		})
	}
	rep.PoCs = make(map[string][]intel.PoC)
	for _, cve := range rep.CVEs {
		rep.PoCs[cve.ID] = []intel.PoC{{CVEID: cve.ID, Repo: "x/y", URL: "https://github.com/x/y", Source: "nvd-ref"}}
	}
	m.autoRep = rep
	m.autoDone = true
	m.tab = tabAuto
	// 40 downs must move selection well past one page and keep it visible.
	for range 40 {
		next, _ := m.Update(keyMsg("down"))
		m = asModel(next)
	}
	if m.cveSel != 40 {
		t.Fatalf("cveSel = %d, want 40", m.cveSel)
	}
	if !strings.Contains(m.View(), "CVE-2024-0040") {
		t.Fatalf("selected CVE not visible in view:\n%s", m.View())
	}
	// Wheel scrolls too.
	before := m.cveSel
	next, _ := m.Update(tea.MouseMsg{Button: tea.MouseButtonWheelDown})
	m = asModel(next)
	if m.cveSel != before+3 {
		t.Fatalf("wheel down: cveSel = %d, want %d", m.cveSel, before+3)
	}
	next, _ = m.Update(tea.MouseMsg{Button: tea.MouseButtonWheelUp})
	m = asModel(next)
	if m.cveSel != before {
		t.Fatalf("wheel up: cveSel = %d, want %d", m.cveSel, before)
	}
	// PgDn jumps a page; G goes to the end.
	m = press(m, "pgdown")
	if m.cveSel <= before {
		t.Fatalf("pgdown did not advance: %d", m.cveSel)
	}
	m = press(m, "G")
	if m.cveSel != 59 {
		t.Fatalf("G: cveSel = %d, want 59", m.cveSel)
	}
	m = press(m, "g")
	if m.cveSel != 0 {
		t.Fatalf("g: cveSel = %d, want 0", m.cveSel)
	}
}

func TestTUIClicks(t *testing.T) {
	m := loadedModel(t, deps{})
	// Click the second finding row (critical sorts first, low second).
	y := m.hardeningRowTop() + 1
	next, _ := m.Update(tea.MouseMsg{X: 5, Y: y, Button: tea.MouseButtonLeft, Action: tea.MouseActionPress})
	m = asModel(next)
	if m.findSel != 1 {
		t.Fatalf("click row: findSel = %d, want 1", m.findSel)
	}
	// Click the Auto-check tab label on the title row.
	next, _ = m.Update(tea.MouseMsg{X: 26, Y: 0, Button: tea.MouseButtonLeft, Action: tea.MouseActionPress})
	m = asModel(next)
	if m.tab != tabAuto {
		t.Fatalf("tab click: tab = %d, want auto", m.tab)
	}
	// Click a Filters row toggles it: sysctl row is index 1 at y=5.
	m = press(m, "3")
	next, _ = m.Update(tea.MouseMsg{X: 5, Y: 5, Button: tea.MouseButtonLeft, Action: tea.MouseActionPress})
	m = asModel(next)
	if m.famSysctl {
		t.Fatal("filter row click should toggle sysctl off")
	}
}

func TestTUILiveScrollWhileRunning(t *testing.T) {
	m := loadedModel(t, deps{})
	m.tab = tabAuto
	m.autoRunning = true
	m.liveBuf = &lineBuffer{}
	for i := range 50 {
		fmt.Fprintf(m.liveBuf, "line %02d\n", i)
	}
	next, _ := m.Update(tickMsg{})
	m = asModel(next)
	if !strings.Contains(m.View(), "line 49") {
		t.Fatalf("tail should follow latest line:\n%s", m.View())
	}
	next, _ = m.Update(tea.MouseMsg{Button: tea.MouseButtonWheelUp})
	m = asModel(next)
	if m.liveBack != 3 {
		t.Fatalf("wheel up liveBack = %d, want 3", m.liveBack)
	}
	m = press(m, "G")
	if m.liveBack != 0 {
		t.Fatalf("G should follow tail: liveBack = %d", m.liveBack)
	}
}

func TestTUICancelAutoDoesNotQuit(t *testing.T) {
	m := loadedModel(t, deps{})
	m.tab = tabAuto
	m.autoRunning = true
	m.liveBuf = &lineBuffer{}
	fmt.Fprintln(m.liveBuf, "[auto] OSV: found something")
	next, quit := m.Update(keyMsg("q"))
	m = asModel(next)
	if quit != nil {
		t.Fatal("q must not quit the app")
	}
	if m.autoRunning || !m.autoCancelled {
		t.Fatalf("q should cancel only: running=%v cancelled=%v", m.autoRunning, m.autoCancelled)
	}
	if !strings.Contains(m.View(), "cancelled") {
		t.Fatalf("cancelled view:\n%s", m.View())
	}
	// The pipeline returns partial results after cancellation.
	next, _ = m.Update(autoDoneMsg{rep: autocheck.Report{
		Kernel: "6.8.0",
		CVEs:   []intel.CVE{{ID: "CVE-2024-0001", Severity: check.High, ExploitRefs: []string{"https://example.com/x"}}},
		PoCs: map[string][]intel.PoC{"CVE-2024-0001": {
			{CVEID: "CVE-2024-0001", Repo: "x/y", URL: "https://example.com/x", Source: "nvd-ref"},
		}},
	}, err: context.Canceled})
	m = asModel(next)
	if !m.autoDone || m.autoErr != "" {
		t.Fatalf("cancelled run: done=%v err=%q", m.autoDone, m.autoErr)
	}
	if !strings.Contains(m.View(), "CVE-2024-0001") {
		t.Fatalf("partial results lost:\n%s", m.View())
	}
}

func TestTUILinksVisibleAndCopyable(t *testing.T) {
	var out bytes.Buffer
	m := loadedModel(t, deps{})
	m.out = &out
	m.tab = tabAuto
	m.autoDone = true
	m.autoRep = autocheck.Report{
		Kernel: "6.8.0",
		CVEs: []intel.CVE{{
			ID: "CVE-2024-1086", Severity: check.High,
			Description: "a flaw",
			References: []string{
				"https://example.com/CVE-2024-1086.c",
				"https://github.com/CVEProject/cvelistV5/blob/main/cves/CVE-2024-1086.json",
			},
		}},
		PoCs: map[string][]intel.PoC{"CVE-2024-1086": {
			{CVEID: "CVE-2024-1086", Repo: "x/CVE-2024-1086", URL: "https://github.com/x/CVE-2024-1086", Source: "nvd-ref"},
		}},
	}
	view := m.View()
	for _, link := range []string{"https://github.com/x/CVE-2024-1086", "https://example.com/CVE-2024-1086.c"} {
		if !strings.Contains(view, link) {
			t.Fatalf("view missing link %q:\n%s", link, view)
		}
	}
	if strings.Contains(view, "CVEProject") {
		t.Fatalf("CVE record shown as a PoC link:\n%s", view)
	}
	next, _ := m.Update(keyMsg("c"))
	m = asModel(next)
	if !strings.Contains(m.notice, "copied 2") {
		t.Fatalf("notice = %q", m.notice)
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(
		"https://github.com/x/CVE-2024-1086\nhttps://example.com/CVE-2024-1086.c\n"))
	if !strings.Contains(out.String(), encoded) {
		t.Fatalf("no OSC 52 clipboard payload: %q", out.String())
	}
}

func TestTUIQLeavesAutoTabButNotApp(t *testing.T) {
	m := loadedModel(t, deps{})
	m.tab = tabAuto
	next, quit := m.Update(keyMsg("q"))
	m = asModel(next)
	if quit != nil {
		t.Fatal("q must not quit")
	}
	if m.tab != tabHardening {
		t.Fatalf("q in auto tab: tab = %d, want hardening", m.tab)
	}
}

func TestTUIHidesCVEsWithoutPoC(t *testing.T) {
	m := loadedModel(t, deps{})
	m.tab = tabAuto
	m.autoDone = true
	m.autoRep = autocheck.Report{
		Kernel: "6.8.0",
		CVEs: []intel.CVE{
			{ID: "CVE-2024-1111", Severity: check.Critical},
			{ID: "CVE-2024-2222", Severity: check.Low},
		},
		PoCs: map[string][]intel.PoC{"CVE-2024-2222": {
			{CVEID: "CVE-2024-2222", Repo: "x/CVE-2024-2222", URL: "https://github.com/x/CVE-2024-2222"},
		}},
		Runs: []autocheck.RunResult{{CVE: "CVE-2024-1111"}},
	}
	visible := m.visibleCVEs()
	if len(visible) != 1 || visible[0].ID != "CVE-2024-2222" {
		t.Fatalf("visible = %+v, want only the CVE with a PoC", visible)
	}
	view := m.View()
	if strings.Contains(view, "CVE-2024-1111") {
		t.Fatalf("PoC-less CVE shown:\n%s", view)
	}
	if !strings.Contains(view, "2 affected  0 in KEV  1 with PoC  1 runs") {
		t.Fatalf("stats line lost:\n%s", view)
	}
}

func TestTUICancelThenRestartIgnoresStaleResult(t *testing.T) {
	m := loadedModel(t, deps{})
	m.tab = tabAuto
	m.autoRunning = true
	next, _ := m.Update(keyMsg("q")) // cancel run 0
	m = asModel(next)
	m = press(m, "enter") // start run 1
	if m.autoRun != 1 || !m.autoRunning {
		t.Fatalf("restart: run=%d running=%v", m.autoRun, m.autoRunning)
	}
	stale := autocheck.Report{Kernel: "stale", CVEs: []intel.CVE{{ID: "CVE-OLD"}}}
	next, _ = m.Update(autoDoneMsg{run: 0, rep: stale})
	m = asModel(next)
	if !m.autoRunning || m.autoDone || m.autoRep.Kernel == "stale" {
		t.Fatalf("stale result applied: running=%v done=%v rep=%+v", m.autoRunning, m.autoDone, m.autoRep)
	}
	fresh := autocheck.Report{Kernel: "6.8.0", CVEs: []intel.CVE{{ID: "CVE-NEW"}}}
	next, _ = m.Update(autoDoneMsg{run: 1, rep: fresh})
	m = asModel(next)
	if m.autoRunning || !m.autoDone || m.autoRep.Kernel != "6.8.0" {
		t.Fatalf("fresh result not applied: running=%v done=%v rep=%+v", m.autoRunning, m.autoDone, m.autoRep)
	}
}

func TestTUIKernelOverride(t *testing.T) {
	m := initialModel(autoLinux(t), deps{kernel: "v5.11"})
	if m.pocKernel != "v5.11" {
		t.Fatalf("pocKernel = %q", m.pocKernel)
	}
	kernel, base, ok := kernelFor(m.linux, host.Info{Kernel: "6.8.0-45-generic"}, m.pocKernel)
	if !ok || kernel != "v5.11" || base != "5.11" {
		t.Fatalf("kernelFor = %q %q %v", kernel, base, ok)
	}
	// Without an override the host release wins.
	kernel, base, ok = kernelFor(m.linux, host.Info{Kernel: "6.8.0-45-generic"}, "")
	if !ok || kernel != "6.8.0-45-generic" || base != "6.8.0" {
		t.Fatalf("host kernelFor = %q %q %v", kernel, base, ok)
	}
}

type versionIntel struct{ version string }

func (f *versionIntel) Lookup(_ context.Context, version string, _ intel.NVDFunc) (intel.Result, error) {
	f.version = version
	return intel.Result{CVEs: []intel.CVE{{ID: "CVE-2024-1086", Severity: check.High}}}, nil
}

func (f *versionIntel) PoCs(context.Context, string) ([]intel.PoC, error) { return nil, nil }

func TestAutoCheckKernelOverrideWired(t *testing.T) {
	fi := &versionIntel{}
	var stdout, stderr bytes.Buffer
	code := runWithDeps([]string{"-a", "--poc-kernel", "v5.11"}, &stdout, &stderr, autoLinux(t), deps{intel: fi})
	if code != exitClean {
		t.Fatalf("exit = %d (stderr %q)", code, stderr.String())
	}
	if fi.version != "5.11" {
		t.Fatalf("lookup version = %q, want 5.11", fi.version)
	}
	if !strings.Contains(stderr.String(), "kernel v5.11 -> 5.11") {
		t.Fatalf("stderr = %q", stderr.String())
	}
}

func TestTUIAcceptsPocKernel(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := runWithDeps([]string{"-t", "--poc-kernel", "v5.11"}, &out, &errBuf, autoLinux(t), deps{stdin: strings.NewReader("\x03")})
	if code != exitClean {
		t.Fatalf("exit = %d (stderr %q)", code, errBuf.String())
	}
}
