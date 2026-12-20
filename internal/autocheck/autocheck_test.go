package autocheck

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/YarBurArt/kishirika/internal/check"
	"github.com/YarBurArt/kishirika/internal/intel"
	"github.com/YarBurArt/kishirika/internal/poc"
)

type fakeIntel struct {
	result intel.Result
	err    error
	pocs   map[string][]intel.PoC
	calls  []string
}

func (f *fakeIntel) Lookup(context.Context, string, intel.NVDFunc) (intel.Result, error) {
	return f.result, f.err
}

func (f *fakeIntel) PoCs(_ context.Context, cveID string) ([]intel.PoC, error) {
	f.calls = append(f.calls, cveID)
	return f.pocs[cveID], nil
}

func score(v float64) *float64 { return &v }

func sampleIntel() *fakeIntel {
	return &fakeIntel{
		result: intel.Result{
			Kernel: "6.8.0", KEVKernel: 10, KEVMatched: 1,
			CVEs: []intel.CVE{
				{ID: "CVE-2024-1086", Severity: check.High, CVSS: score(7.8), InKEV: true},
				{ID: "CVE-2023-0001", Severity: check.Low, CVSS: score(2.0)},
			},
		},
		pocs: map[string][]intel.PoC{
			"CVE-2024-1086": {
				{CVEID: "CVE-2024-1086", Repo: "a/b", URL: "https://github.com/a/b"},
				{CVEID: "CVE-2024-1086", Repo: "c/d", URL: "https://github.com/c/d"},
			},
		},
	}
}

func TestRunPipeline(t *testing.T) {
	var progress bytes.Buffer
	fi := sampleIntel()
	rep, err := Run(context.Background(), Options{
		Kernel: "6.8.0-45-generic", Intel: fi, Progress: &progress, SkipVMCheck: true,
		RunPoc: func(context.Context, poc.Options) (poc.Outcome, error) {
			return poc.Outcome{Verdict: "reproduced", Vulnerability: "vulnerable", Reason: "root-proof", DurationMS: 12}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	s := rep.Summary()
	if s.CVEs != 2 || s.InKEV != 1 || s.WithPoC != 1 || s.Runs != 2 || s.Reproduced != 2 || s.Vulnerable != 2 {
		t.Fatalf("summary = %+v", s)
	}
	if !rep.Findings() {
		t.Fatal("expected findings")
	}
	for _, want := range []string{"[auto] kernel 6.8.0-45-generic -> 6.8.0", "CVE-2024-1086", "run 1/2", "summary:"} {
		if !strings.Contains(progress.String(), want) {
			t.Fatalf("progress missing %q:\n%s", want, progress.String())
		}
	}
}

func TestRunCapsAndSeverityFilter(t *testing.T) {
	fi := sampleIntel()
	rep, err := Run(context.Background(), Options{
		BaseVersion: "6.8.0", Intel: fi, SkipVMCheck: true, MinSeverity: check.High, MaxRuns: 1,
		RunPoc: func(context.Context, poc.Options) (poc.Outcome, error) {
			return poc.Outcome{Verdict: "ran-clean", Vulnerability: "not-vulnerable"}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.HiddenCVEs() != 1 {
		t.Fatalf("hidden = %d, want 1", rep.HiddenCVEs())
	}
	if len(fi.calls) != 2 {
		t.Fatalf("search calls = %v, want both CVEs searched", fi.calls)
	}
	var text bytes.Buffer
	if err := Text(&text, rep); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(text.String(), "CVE-2023-0001") || !strings.Contains(text.String(), "CVE-2024-1086") {
		t.Fatalf("text filter wrong:\n%s", text.String())
	}
	skipped := 0
	for _, run := range rep.Runs {
		if run.Skipped != "" {
			skipped++
		}
	}
	if skipped != 1 {
		t.Fatalf("runs = %+v, want 1 skipped by cap", rep.Runs)
	}
}

func TestRunVMCheckSkipsExecution(t *testing.T) {
	fi := sampleIntel()
	rep, err := Run(context.Background(), Options{
		BaseVersion: "6.8.0", Intel: fi,
		VMCheck: func() error { return errors.New("no vng") },
		RunPoc: func(context.Context, poc.Options) (poc.Outcome, error) {
			t.Fatal("runner must not be called")
			return poc.Outcome{}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rep.ExecNote, "execution skipped") || len(rep.Runs) != 0 {
		t.Fatalf("rep = %+v", rep)
	}
}

func TestRunLookupError(t *testing.T) {
	fi := &fakeIntel{err: errors.New("both feeds down")}
	rep, err := Run(context.Background(), Options{BaseVersion: "6.8.0", Intel: fi})
	if err == nil {
		t.Fatal("want error")
	}
	if rep.Base != "6.8.0" {
		t.Fatalf("rep.Base = %q", rep.Base)
	}
}

func TestRunBadVersion(t *testing.T) {
	if _, err := Run(context.Background(), Options{Kernel: "weird", Intel: sampleIntel()}); err == nil {
		t.Fatal("want error for unparsable kernel")
	}
}

func TestRunParallelWorkers(t *testing.T) {
	fi := &fakeIntel{
		result: intel.Result{Kernel: "6.8.0", CVEs: []intel.CVE{{ID: "CVE-2024-1086", Severity: check.High}}},
		pocs: map[string][]intel.PoC{
			"CVE-2024-1086": {
				{CVEID: "CVE-2024-1086", Repo: "a/1", URL: "https://example.com/1"},
				{CVEID: "CVE-2024-1086", Repo: "a/2", URL: "https://example.com/2"},
				{CVEID: "CVE-2024-1086", Repo: "a/3", URL: "https://example.com/3"},
				{CVEID: "CVE-2024-1086", Repo: "a/4", URL: "https://example.com/4"},
			},
		},
	}
	var cur, peak atomic.Int64
	started := time.Now()
	rep, err := Run(context.Background(), Options{
		BaseVersion: "6.8.0", Intel: fi, SkipVMCheck: true, Workers: 4, MaxPerCVEPoc: 4, MaxRuns: 8,
		RunPoc: func(context.Context, poc.Options) (poc.Outcome, error) {
			n := cur.Add(1)
			for {
				old := peak.Load()
				if n <= old || peak.CompareAndSwap(old, n) {
					break
				}
			}
			time.Sleep(60 * time.Millisecond)
			cur.Add(-1)
			return poc.Outcome{Verdict: "ran-clean", Vulnerability: "not-vulnerable"}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if peak.Load() < 2 {
		t.Fatalf("peak concurrency = %d, want >=2 (parallel pool)", peak.Load())
	}
	if peak.Load() > 4 {
		t.Fatalf("peak concurrency = %d, want <=4", peak.Load())
	}
	if elapsed := time.Since(started); elapsed > 200*time.Millisecond {
		t.Fatalf("4 runs took %v; sequential would be >=240ms", elapsed)
	}
	// Order is preserved despite parallel completion.
	for i, want := range []string{"a/1", "a/2", "a/3", "a/4"} {
		if rep.Runs[i].PoC.Repo != want {
			t.Fatalf("run %d = %s, want %s", i, rep.Runs[i].PoC.Repo, want)
		}
	}
}

func TestRunUsesNVDRefPoCsWithoutSearch(t *testing.T) {
	fi := &fakeIntel{
		result: intel.Result{Kernel: "6.8.0", CVEs: []intel.CVE{{
			ID: "CVE-2024-1086", Severity: check.High, CVSS: score(7.8),
			ExploitRefs: []string{"https://github.com/Notselwyn/CVE-2024-1086"},
		}}},
		pocs: map[string][]intel.PoC{},
	}
	var progress bytes.Buffer
	rep, err := Run(context.Background(), Options{
		BaseVersion: "6.8.0", Intel: fi, SkipVMCheck: true, Progress: &progress,
		RunPoc: func(context.Context, poc.Options) (poc.Outcome, error) {
			return poc.Outcome{Verdict: "ran-clean", Vulnerability: "not-vulnerable"}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(fi.calls) != 0 {
		t.Fatalf("GitHub search called for %v, want ref candidates only", fi.calls)
	}
	got := rep.PoCs["CVE-2024-1086"]
	if len(got) != 1 || got[0].Source != "nvd-ref" {
		t.Fatalf("pocs = %+v", got)
	}
	if !strings.Contains(progress.String(), "(refs)") {
		t.Fatalf("progress missing refs source:\n%s", progress.String())
	}
}

func TestReportTextJSON(t *testing.T) {
	rep := Report{Kernel: "6.8.0-1", Base: "6.8.0", CVEs: []intel.CVE{{ID: "CVE-2024-1", Severity: check.High, InKEV: true}}}
	var buf bytes.Buffer
	if err := Text(&buf, rep); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "CVE-2024-1") || !strings.Contains(buf.String(), "[KEV]") {
		t.Fatalf("text = %q", buf.String())
	}
	buf.Reset()
	if err := JSON(&buf, rep, testNow()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"in_kev": 1`) && !strings.Contains(buf.String(), `"in_kev":1`) {
		t.Fatalf("json = %q", buf.String())
	}
}

func TestProgressShowsOnlyPoCCVEsInRiskOrder(t *testing.T) {
	fi := &fakeIntel{result: intel.Result{Kernel: "6.8.0", CVEs: []intel.CVE{
		{
			ID: "CVE-2024-0001", Severity: check.Critical, CVSS: score(9.8),
			ExploitRefs: []string{"https://github.com/x/CVE-2024-0001"},
		},
		{
			ID: "CVE-2024-0002", Severity: check.High, CVSS: score(7.8),
			ExploitRefs: []string{"https://github.com/x/CVE-2024-0002"},
		},
		{ID: "CVE-2024-0003", Severity: check.Low},
	}}}
	var progress bytes.Buffer
	_, err := Run(context.Background(), Options{
		Kernel: "6.8.0", BaseVersion: "6.8.0", Intel: fi, SkipVMCheck: true, Progress: &progress,
		RunPoc: func(context.Context, poc.Options) (poc.Outcome, error) {
			return poc.Outcome{Verdict: "ran-clean"}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	got := progress.String()
	for _, want := range []string{"CVE-2024-0001 critical CVSS:9.8", "CVE-2024-0002 high CVSS:7.8"} {
		if !strings.Contains(got, want) {
			t.Fatalf("progress missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "CVE-2024-0003") || strings.Contains(got, "more") {
		t.Fatalf("progress should omit PoC-less CVEs and the truncation line:\n%s", got)
	}
	if strings.Index(got, "CVE-2024-0001") > strings.Index(got, "CVE-2024-0002") {
		t.Fatalf("critical PoC should be listed first:\n%s", got)
	}
}

func TestRunCancelledReturnsError(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rep, err := Run(ctx, Options{BaseVersion: "6.8.0", Intel: sampleIntel(), SkipVMCheck: true})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if len(rep.CVEs) != 2 {
		t.Fatalf("partial report lost: %+v", rep)
	}
}
