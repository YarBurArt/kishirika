// Package autocheck looks up CVEs for a kernel version, finds PoCs and runs
// them in microVMs. Progress goes to the supplied writer; the caller renders
// the report.
package autocheck

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/YarBurArt/kishirika/internal/check"
	"github.com/YarBurArt/kishirika/internal/host"
	"github.com/YarBurArt/kishirika/internal/intel"
	"github.com/YarBurArt/kishirika/internal/poc"
)

const (
	defaultMaxPerCVE = 3
	defaultMaxRuns   = 8
	defaultWorkers   = 4
)

// Intel is the lookup and PoC search surface. *intel.Client implements it.
type Intel interface {
	Lookup(ctx context.Context, version string, search intel.NVDFunc) (intel.Result, error)
	PoCs(ctx context.Context, cveID string) ([]intel.PoC, error)
}

type PocRunner func(ctx context.Context, o poc.Options) (poc.Outcome, error)

type Options struct {
	Kernel      string // full release, e.g. 6.8.0-45-generic
	BaseVersion string // normalized, e.g. 6.8.0; derived from Kernel when empty
	BuildDate   time.Time
	Linux       *host.Linux
	Intel       Intel
	Search      intel.NVDFunc // defaults to the client's NVD search
	RunPoc      PocRunner     // defaults to poc.New().Run
	// VMCheck gates execution. Injecting a runner skips the VM check unless
	// this is set.
	VMCheck     func() error
	SkipVMCheck bool
	Progress    io.Writer
	MinSeverity check.Severity
	PocKernel   string
	PocArgs     string
	// MaxSearch caps GitHub searches when > 0; 0 searches every CVE.
	MaxSearch    int
	MaxPerCVEPoc int
	MaxRuns      int
	// Workers caps concurrent PoC VM runs (default 4).
	Workers int
}

type RunResult struct {
	CVE     string      `json:"cve"`
	PoC     intel.PoC   `json:"poc"`
	Outcome poc.Outcome `json:"outcome"`
	Skipped string      `json:"skipped,omitempty"` // set instead of Outcome when not run
}

type Summary struct {
	CVEs       int `json:"cves"`
	InKEV      int `json:"in_kev"`
	WithPoC    int `json:"with_poc"`
	PoCsFound  int `json:"pocs_found"`
	Runs       int `json:"runs"`
	Reproduced int `json:"reproduced"`
	Vulnerable int `json:"vulnerable"`
	NotVuln    int `json:"not_vulnerable"`
	Inconcl    int `json:"inconclusive"`
	Failed     int `json:"failed"`
}

type Report struct {
	Kernel    string                 `json:"kernel"`
	Base      string                 `json:"base_version"`
	BuildDate time.Time              `json:"build_date,omitzero"`
	NVDStatus string                 `json:"nvd_status,omitempty"`
	OSVStatus string                 `json:"osv_status,omitempty"`
	KEVStatus string                 `json:"kev_status,omitempty"`
	KEVKernel int                    `json:"kev_kernel_entries"`
	Truncated bool                   `json:"truncated,omitempty"`
	CVEs      []intel.CVE            `json:"cves"`
	PoCs      map[string][]intel.PoC `json:"pocs,omitempty"`
	Runs      []RunResult            `json:"runs,omitempty"`
	ExecNote  string                 `json:"exec_note,omitempty"`
	hidden    int
	// minSeverity hides CVEs from Text only; JSON, PoC search, runs and
	// exit codes always use the full report.
	minSeverity check.Severity
}

func (r Report) Summary() Summary {
	s := Summary{CVEs: len(r.CVEs)}
	for _, cve := range r.CVEs {
		if cve.InKEV {
			s.InKEV++
		}
	}
	for _, list := range r.PoCs {
		if len(list) > 0 {
			s.WithPoC++
		}
		s.PoCsFound += len(list)
	}
	for _, run := range r.Runs {
		if run.Skipped != "" {
			continue
		}
		s.Runs++
		switch {
		case run.Outcome.Verdict == "reproduced" || run.Outcome.Vulnerability == "vulnerable":
			s.Reproduced++
			if run.Outcome.Vulnerability == "vulnerable" {
				s.Vulnerable++
			}
		case run.Outcome.Vulnerability == "not-vulnerable":
			s.NotVuln++
		case run.Outcome.Verdict == "failed":
			s.Failed++
		default:
			s.Inconcl++
		}
	}
	return s
}

// HiddenCVEs counts CVEs below the severity filter used for text display.
func (r Report) HiddenCVEs() int { return r.hidden }

// MinSeverity is the threshold hidden from the text report.
func (r Report) MinSeverity() check.Severity { return r.minSeverity }

// Findings reports whether the run closes as findings (exit 1).
func (r Report) Findings() bool {
	s := r.Summary()
	return s.InKEV > 0 || s.Reproduced > 0
}

// say writes one progress line, serialized so parallel PoC workers cannot
// interleave partial lines.

func defaultVMCheck() error {
	if _, err := exec.LookPath("vng"); err != nil {
		return fmt.Errorf("virtme-ng (vng) not found: %w", err)
	}
	f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("/dev/kvm: %w", err)
	}
	return f.Close()
}

// Run executes the pipeline. A non-nil error means the run is inconclusive
// (exit 2): the Report is still returned with whatever stages completed.
func Run(ctx context.Context, o Options) (Report, error) {
	base := o.BaseVersion
	if base == "" {
		version, _, ok := host.KernelVersion(o.Kernel)
		if !ok {
			return Report{Kernel: o.Kernel}, fmt.Errorf("cannot parse kernel version from %q", o.Kernel)
		}
		base = version
	}
	maxSearch := o.MaxSearch // 0 = search every selected CVE
	maxPerCVE := positive(o.MaxPerCVEPoc, defaultMaxPerCVE)
	maxRuns := positive(o.MaxRuns, defaultMaxRuns)
	workers := positive(o.Workers, defaultWorkers)

	var progressMu sync.Mutex
	say := func(format string, args ...any) {
		if o.Progress == nil {
			return
		}
		progressMu.Lock()
		defer progressMu.Unlock()
		fmt.Fprintf(o.Progress, "[auto] "+format+"\n", args...)
	}

	say("kernel %s -> %s", valueOr(o.Kernel, "unknown"), base)

	result, lookupErr := o.lookup(ctx, base)
	rep := Report{
		Kernel: o.Kernel, Base: base, BuildDate: o.BuildDate,
		NVDStatus: result.NVDStatus, OSVStatus: result.OSVStatus, KEVStatus: result.KEVStatus,
		KEVKernel: result.KEVKernel, Truncated: result.Truncated,
		CVEs: result.CVEs, minSeverity: o.MinSeverity,
	}
	if result.KEVStatus != "" {
		say("KEV: %s", result.KEVStatus)
	} else {
		say("CISA KEV: %d kernel entries, %d matched", result.KEVKernel, result.KEVMatched)
	}
	if result.OSVStatus != "" {
		say("OSV: %s (falling back to NVD ranges)", result.OSVStatus)
	} else {
		say("OSV: %d CVEs affect %s (kernel CNA ranges)", len(result.CVEs), base)
	}
	if result.NVDStatus != "" {
		say("NVD: %s", result.NVDStatus)
	} else if rep.Truncated {
		say("NVD: metadata pool truncated at page cap")
	}
	// Print only CVEs with a public PoC reference. Lookup sorts by KEV, then
	// severity and CVSS. The rest stay in JSON.
	for _, cve := range result.CVEs {
		if len(cve.ReferencePoCs()) == 0 {
			continue
		}
		marker := ""
		if cve.InKEV {
			marker = " KEV"
			if cve.Ransomware {
				marker += " ransomware"
			}
		}
		score := "-"
		if cve.CVSS != nil {
			score = fmt.Sprintf("%.1f", *cve.CVSS)
		}
		say("  %s %s CVSS:%s%s", cve.ID, valueOr(string(cve.Severity), "-"), score, marker)
	}
	if lookupErr != nil {
		return rep, lookupErr
	}
	if len(result.CVEs) == 0 {
		return rep, fmt.Errorf("no CVEs matched kernel %s (OSV status %q, NVD status %q)", base, emptyTo(result.OSVStatus, "ok"), emptyTo(result.NVDStatus, "ok"))
	}

	// PoC search covers every matched CVE. MinSeverity only hides rows in
	// the text report; pruning work here would change JSON and exit codes.
	searchList := result.CVEs
	for _, cve := range result.CVEs {
		if cve.Severity.Rank() < o.MinSeverity.Rank() {
			rep.hidden++
		}
	}
	if maxSearch > 0 && len(searchList) > maxSearch {
		say("PoC search: capped at %d of %d CVEs", maxSearch, len(searchList))
		searchList = searchList[:maxSearch]
	} else {
		say("PoC search: %d CVEs (NVD exploit refs first, then GitHub)", len(searchList))
	}

	rep.PoCs = make(map[string][]intel.PoC)
	for i, cve := range searchList {
		if err := ctx.Err(); err != nil {
			say("PoC search stopped at %d/%d: %v", i, len(searchList), err)
			break
		}
		// Exploit references in the CVE record cost no search and usually
		// beat GitHub results. Search GitHub only when there are none.
		pocs := cve.ReferencePoCs()
		source := "refs"
		if len(pocs) == 0 {
			found, err := o.Intel.PoCs(ctx, cve.ID)
			if err != nil {
				say("  %s: PoC search failed: %v", cve.ID, err)
				continue
			}
			pocs = found
			source = "github"
		}
		if len(pocs) > maxPerCVE {
			pocs = pocs[:maxPerCVE]
		}
		rep.PoCs[cve.ID] = pocs
		if len(pocs) > 0 {
			link := pocs[0].URL
			if link == "" {
				link = "https://github.com/" + pocs[0].Repo
			}
			say("  %s: %d PoC candidates (%s) %s", cve.ID, len(pocs), source, link)
		}
	}
	if err := ctx.Err(); err != nil {
		return rep, err
	}

	var vmErr error
	if !o.SkipVMCheck {
		switch {
		case o.VMCheck != nil:
			vmErr = o.VMCheck()
		case o.RunPoc == nil:
			vmErr = defaultVMCheck()
		}
	}
	if vmErr != nil {
		rep.ExecNote = "execution skipped: " + vmErr.Error()
		say("%s", rep.ExecNote)
		return rep, nil
	}
	runner := o.RunPoc
	if runner == nil {
		r := poc.New()
		runner = func(ctx context.Context, opts poc.Options) (poc.Outcome, error) {
			return r.Run(ctx, opts)
		}
	}
	linux := o.Linux
	if linux == nil {
		linux = host.NewLinux()
	}
	rep.Runs = executeAll(ctx, runner, linux, o, rep, searchList, maxRuns, workers, say)
	if err := ctx.Err(); err != nil {
		return rep, err
	}
	s := rep.Summary()
	say("summary: %d CVEs, %d in KEV, %d with PoC, %d runs, %d reproduced", s.CVEs, s.InKEV, s.WithPoC, s.Runs, s.Reproduced)
	return rep, nil
}

// executeAll runs candidates through a worker pool (default 4 VMs at once).
// Results keep candidate order regardless of completion order; candidates
// past the run cap are recorded as skipped. Each worker owns its VM run:
// poc.Runner stages into a unique temp dir, so runs are independent.
func executeAll(ctx context.Context, runner PocRunner, linux *host.Linux, o Options, rep Report, searchList []intel.CVE, maxRuns, workers int, say func(string, ...any)) []RunResult {
	type task struct {
		cve string
		poc intel.PoC
	}
	var tasks []task
	for _, cve := range searchList {
		for _, candidate := range rep.PoCs[cve.ID] {
			tasks = append(tasks, task{cve: cve.ID, poc: candidate})
		}
	}
	runnable := min(len(tasks), maxRuns)
	results := make([]RunResult, len(tasks))
	for i, t := range tasks {
		results[i] = RunResult{CVE: t.cve, PoC: t.poc}
		if i >= runnable {
			results[i].Skipped = "run cap reached"
		}
	}
	if runnable == 0 {
		return results
	}
	workers = min(workers, runnable)
	var next atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(next.Add(1) - 1)
				if i >= runnable {
					return
				}
				t := tasks[i]
				if err := ctx.Err(); err != nil {
					results[i].Skipped = err.Error()
					continue
				}
				say("run %d/%d %s %s ...", i+1, runnable, t.cve, t.poc.Repo)
				out, err := runner(ctx, poc.Options{
					Source: t.poc.URL, Args: o.PocArgs, Kernel: o.PocKernel, Linux: linux,
				})
				if err != nil {
					say("  -> [%s %s] error: %v", t.cve, t.poc.Repo, err)
					results[i].Skipped = err.Error()
					continue
				}
				say("  -> [%s %s] %s (%s) %s, %dms", t.cve, t.poc.Repo, out.Verdict, valueOr(out.Vulnerability, "inconclusive"), out.Reason, out.DurationMS)
				results[i].Outcome = out
			}
		}()
	}
	wg.Wait()
	return results
}

func (o Options) lookup(ctx context.Context, base string) (intel.Result, error) {
	if o.Intel == nil {
		return intel.Result{}, fmt.Errorf("no intel client configured")
	}
	return o.Intel.Lookup(ctx, base, o.Search)
}

// SelectedCVEs returns the CVEs PoC search ran over, in search order.
func (r Report) SelectedCVEs() []intel.CVE {
	ids := make([]string, 0, len(r.PoCs))
	for id := range r.PoCs {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	out := make([]intel.CVE, 0, min(len(ids), len(r.CVEs)))
	byID := make(map[string]intel.CVE, len(r.CVEs))
	for _, cve := range r.CVEs {
		byID[cve.ID] = cve
	}
	for _, id := range ids {
		if cve, ok := byID[id]; ok {
			out = append(out, cve)
		}
	}
	return out
}

func positive(v, def int) int {
	if v > 0 {
		return v
	}
	return def
}

func valueOr(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

func emptyTo(v, fallback string) string { return valueOr(v, fallback) }
