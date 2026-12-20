package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/YarBurArt/kishirika/internal/autocheck"
	"github.com/YarBurArt/kishirika/internal/baseline"
	"github.com/YarBurArt/kishirika/internal/check"
	"github.com/YarBurArt/kishirika/internal/check/selinux"
	"github.com/YarBurArt/kishirika/internal/check/sysctl"
	"github.com/YarBurArt/kishirika/internal/host"
	"github.com/YarBurArt/kishirika/internal/intel"
	"github.com/YarBurArt/kishirika/internal/poc"
	"github.com/YarBurArt/kishirika/internal/report"
)

// the release workflow overrides this with -X main.toolVersion=<tag without v>
var toolVersion = "0.1.0"

const (
	exitClean       = 0
	exitFindings    = 1
	exitUsage       = 2
	exitUnsupported = 3
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	return runWith(args, stdout, stderr, host.NewLinux())
}

func runWith(args []string, stdout, stderr io.Writer, linux *host.Linux) int {
	return runWithDeps(args, stdout, stderr, linux, deps{})
}

type pocRunner func(context.Context, poc.Options) (poc.Outcome, error)

type deps struct {
	pocRun pocRunner
	intel  autocheck.Intel
	search intel.NVDFunc
	stdin  io.Reader
	// kernel overrides the CVE lookup version and the VM boot kernel (-t).
	kernel string
}

func (d deps) intelClient() autocheck.Intel {
	if d.intel != nil {
		return d.intel
	}
	return &intelAdapter{client: intel.NewClientFromEnv()}
}

// intelAdapter adapts *intel.Client to autocheck.Intel.
type intelAdapter struct {
	client *intel.Client
}

func (a *intelAdapter) Lookup(ctx context.Context, version string, search intel.NVDFunc) (intel.Result, error) {
	return a.client.Lookup(ctx, version, search)
}

func (a *intelAdapter) PoCs(ctx context.Context, cveID string) ([]intel.PoC, error) {
	return a.client.PoCs(ctx, cveID)
}

func runWithPoc(args []string, stdout, stderr io.Writer, linux *host.Linux, runPoc pocRunner) int {
	return runWithDeps(args, stdout, stderr, linux, deps{pocRun: runPoc})
}

// listFlag collects repeated --family values (comma-separated allowed).
type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }

func (l *listFlag) Set(value string) error {
	for _, part := range strings.Split(value, ",") {
		if part = strings.TrimSpace(part); part != "" {
			*l = append(*l, part)
		}
	}
	return nil
}

func runWithDeps(args []string, stdout, stderr io.Writer, linux *host.Linux, d deps) int {
	for _, arg := range args {
		if arg == "-h" || arg == "--help" || arg == "help" {
			usage(stdout)
			return exitClean
		}
	}

	fs := flag.NewFlagSet("kishirika", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { usage(stderr) }

	var both, params, selinuxOnly, verbose, autoCheck, tuiMode bool
	fs.BoolVar(&both, "check-hardening", false, "")
	fs.BoolVar(&both, "c", false, "")
	fs.BoolVar(&params, "sysctl", false, "")
	fs.BoolVar(&params, "p", false, "")
	fs.BoolVar(&selinuxOnly, "selinux", false, "")
	fs.BoolVar(&selinuxOnly, "e", false, "")
	fs.BoolVar(&verbose, "verbose", false, "")
	fs.BoolVar(&verbose, "v", false, "")
	asJSON := fs.Bool("json", false, "")
	fs.BoolVar(&autoCheck, "auto-check", false, "")
	fs.BoolVar(&autoCheck, "a", false, "")
	fs.BoolVar(&tuiMode, "tui", false, "")
	fs.BoolVar(&tuiMode, "t", false, "")
	pocSource := fs.String("run-poc", "", "")
	fs.StringVar(pocSource, "r", "", "")
	pocArgs := fs.String("poc-args", "", "")
	pocKernel := fs.String("poc-kernel", "", "")
	pocLog := fs.String("poc-log", "", "")
	minSeverity := fs.String("min-severity", "", "")
	var families listFlag
	fs.Var(&families, "family", "")
	fs.Var(&families, "families", "")
	reportPath := fs.String("report", "", "")
	fs.StringVar(reportPath, "o", "", "")

	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "kishirika: unexpected argument %q\n\n", fs.Arg(0))
		usage(stderr)
		return exitUsage
	}
	usageErr := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "kishirika: "+format+"\n", a...)
		fmt.Fprintln(stderr)
		usage(stderr)
		return exitUsage
	}
	if strings.ContainsAny(*pocArgs, "\r\n") {
		fmt.Fprintln(stderr, "kishirika: --poc-args must be a single line")
		return exitUsage
	}
	severity := check.Info
	if *minSeverity != "" {
		parsed, ok := check.ParseSeverity(*minSeverity)
		if !ok {
			return usageErr("invalid --min-severity %q (want info, low, medium, high or critical)", *minSeverity)
		}
		severity = parsed
	}
	for _, fam := range families {
		if fam != sysctl.Family && fam != selinux.Family {
			return usageErr("unknown --family %q (want %s or %s)", fam, sysctl.Family, selinux.Family)
		}
	}
	if tuiMode && (autoCheck || *pocSource != "" || both || params || selinuxOnly ||
		*asJSON || *reportPath != "" || *pocLog != "" || *minSeverity != "" ||
		len(families) > 0 || verbose) {
		return usageErr("--tui cannot be combined with -a, -r, -c/-p/-e, --json, --report, --poc-log, --min-severity, --family or -v")
	}
	if autoCheck && *pocSource != "" {
		return usageErr("-a/--auto-check cannot be combined with --run-poc/-r")
	}
	if autoCheck && (both || params || selinuxOnly) {
		return usageErr("-a/--auto-check cannot be combined with -c/-p/-e")
	}
	if autoCheck && len(families) > 0 {
		return usageErr("--family applies to the hardening checks, not to -a")
	}
	if *pocLog != "" && autoCheck {
		return usageErr("--poc-log needs --run-poc/-r (auto-check runs many PoCs)")
	}
	if (*pocLog != "" || *pocArgs != "") && *pocSource == "" && !autoCheck {
		return usageErr("--poc-log and --poc-args need --run-poc/-r")
	}
	if *pocKernel != "" && *pocSource == "" && !autoCheck && !tuiMode {
		return usageErr("--poc-kernel needs --run-poc/-r, -a or -t")
	}

	if tuiMode {
		stdin := d.stdin
		if stdin == nil {
			stdin = os.Stdin
		}
		d.kernel = *pocKernel
		return runTUI(stdin, stdout, stderr, linux, d)
	}

	// --report tees stdout into a 0600 file; progress stays on stderr.
	var reportFile *os.File
	out := stdout
	if *reportPath != "" {
		file, err := os.OpenFile(*reportPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			fmt.Fprintf(stderr, "kishirika: %v\n", err)
			return exitUsage
		}
		reportFile = file
		defer func() { _ = file.Close() }()
		out = io.MultiWriter(stdout, file)
	}

	if *pocSource != "" {
		runner := d.pocRun
		if runner == nil {
			r := poc.New()
			runner = func(ctx context.Context, o poc.Options) (poc.Outcome, error) { return r.Run(ctx, o) }
		}
		return runPocOnce(*pocSource, *pocArgs, *pocKernel, *pocLog, *asJSON, out, stderr, linux, runner)
	}

	if autoCheck {
		return runAutoCheck(*pocKernel, *pocArgs, *asJSON, out, stderr, linux, d, severity)
	}

	wantSysctl, wantSelinux := params, selinuxOnly
	if both || (!wantSysctl && !wantSelinux) {
		wantSysctl, wantSelinux = true, true
	}

	res, info := hardeningResult(linux, wantSysctl, wantSelinux)

	opt := report.Options{
		ToolVersion: toolVersion, Verbose: verbose, Now: time.Now(),
		MinSeverity: severity, Families: families,
	}

	var err error
	if *asJSON {
		err = report.JSON(out, res, info, opt)
	} else {
		err = report.Text(out, res, info, opt)
	}
	if err != nil {
		fmt.Fprintf(stderr, "kishirika: %v\n", err)
		return exitUsage
	}
	if hidden := report.HiddenCount(res, opt); hidden > 0 {
		fmt.Fprintf(stderr, "kishirika: %d findings hidden by filters\n", hidden)
	}
	_ = reportFile

	switch counts := res.Counts(); {
	case !res.AnyRan():
		fmt.Fprintln(stderr, "kishirika: nothing could be checked on this host")
		return exitUnsupported
	case counts.Fail > 0:
		return exitFindings
	default:
		return exitClean
	}
}

// hardeningResult runs the selected families side by side; shared by the
// CLI report and the TUI dashboard.
func hardeningResult(linux *host.Linux, wantSysctl, wantSelinux bool) (check.Result, host.Info) {
	info := linux.Info()
	var res check.Result
	jobs := make([]func() check.Family, 0, 2)
	if wantSysctl {
		jobs = append(jobs, func() check.Family {
			return family(linux.SysctlAvailable(), linux.SysctlRoot, "procfs", sysctl.Family,
				func() []check.Finding { return sysctl.Evaluate(baseline.Sysctl(), linux) })
		})
	}
	if wantSelinux {
		jobs = append(jobs, func() check.Family {
			// State findings still apply when selinuxfs is absent, which is how
			// a kernel booted without SELinux looks.
			if !linux.SelinuxAvailable() && info.SELinux == nil {
				return check.Family{Name: selinux.Family, Reason: linux.BooleanRoot + " not mounted"}
			}
			checks := baseline.SELinux()
			if !linux.SelinuxAvailable() {
				checks = nil
			}
			return check.Family{
				Name: selinux.Family, Ran: true,
				Findings: selinux.Evaluate(checks, linux, info.SELinux),
			}
		})
	}
	res.Families = make([]check.Family, len(jobs))
	var wg sync.WaitGroup
	for i, job := range jobs {
		wg.Add(1)
		go func(i int, job func() check.Family) {
			defer wg.Done()
			res.Families[i] = job()
		}(i, job)
	}
	wg.Wait()
	return res, info
}

// kernelFor returns the release for both the CVE lookup and the PoC VM.
// An override changes both, since looking up host CVEs while booting an old
// kernel gives the wrong affected set.
func kernelFor(linux *host.Linux, info host.Info, override string) (kernel, base string, ok bool) {
	if override != "" {
		base, _, ok = host.KernelVersion(strings.TrimPrefix(override, "v"))
		return override, base, ok
	}
	if base, _, ok = linux.KernelBaseVersion(); !ok {
		base, _, ok = host.KernelVersion(info.Kernel)
	}
	return info.Kernel, base, ok
}

func buildDateFor(override string, at time.Time) time.Time {
	if override != "" {
		return time.Time{} // the override kernel is not the host that was stamped
	}
	return at
}

func runAutoCheck(kernelOverride, pocArgs string, asJSON bool, stdout, stderr io.Writer, linux *host.Linux, d deps, minSeverity check.Severity) int {
	info := linux.Info()
	kernel, base, ok := kernelFor(linux, info, kernelOverride)
	if !ok {
		fmt.Fprintf(stderr, "kishirika: cannot determine kernel version from %q\n", kernel)
		return exitUnsupported
	}
	client := d.intelClient()
	rep, err := autocheck.Run(context.Background(), autocheck.Options{
		Kernel:      kernel,
		BaseVersion: base,
		BuildDate:   buildDateFor(kernelOverride, info.BuildDate),
		Linux:       linux,
		Intel:       client,
		Search:      d.search,
		RunPoc:      autocheck.PocRunner(d.pocRun), // nil = real runner with VM preflight
		Progress:    stderr,
		MinSeverity: minSeverity,
		PocKernel:   kernelOverride,
		PocArgs:     pocArgs,
	})
	var renderErr error
	if asJSON {
		renderErr = autocheck.JSON(stdout, rep, time.Now())
	} else {
		renderErr = autocheck.Text(stdout, rep)
	}
	if renderErr != nil {
		fmt.Fprintf(stderr, "kishirika: %v\n", renderErr)
		return exitUsage
	}
	if hidden := rep.HiddenCVEs(); hidden > 0 {
		fmt.Fprintf(stderr, "kishirika: %d CVEs hidden by severity filter\n", hidden)
	}
	if err != nil {
		fmt.Fprintf(stderr, "kishirika: %v\n", err)
		return exitUsage
	}
	if rep.Findings() {
		return exitFindings
	}
	return exitClean
}

func runPocOnce(source, args, kernel, logPath string, asJSON bool, stdout, stderr io.Writer, linux *host.Linux, runPoc pocRunner) int {
	out, err := runPoc(context.Background(), poc.Options{Source: source, Args: args, Kernel: kernel, LogPath: logPath, Linux: linux})
	if err != nil {
		fmt.Fprintf(stderr, "kishirika: %v\n", err)
		return exitUsage
	}
	render := poc.Text
	if asJSON {
		render = poc.JSON
	}
	if err := render(stdout, out); err != nil {
		fmt.Fprintf(stderr, "kishirika: %v\n", err)
		return exitUsage
	}
	if logPath != "" {
		fmt.Fprintf(stderr, "kishirika: full log: %s\n", logPath)
	}
	if out.Verdict == "unsupported" {
		return exitUnsupported
	}
	switch out.Vulnerability {
	case "vulnerable":
		return exitFindings
	case "not-vulnerable":
		return exitClean
	case "inconclusive":
		return exitUsage
	}
	switch out.Verdict {
	case "ran-clean":
		return exitClean
	case "reproduced", "failed":
		return exitFindings
	case "unsupported":
		return exitUnsupported
	default:
		return exitUsage
	}
}

func family(available bool, root, mount, name string, evaluate func() []check.Finding) check.Family {
	if !available {
		return check.Family{Name: name, Reason: mount + " not mounted at " + root}
	}
	return check.Family{Name: name, Ran: true, Findings: evaluate()}
}

func usage(w io.Writer) {
	fmt.Fprint(w, `kishirika - checks the practical functionality of Linux kernel exploits

Hardening checks cover kernel parameters and SELinux booleans/policies;
-a adds a CVE lookup by kernel version and PoC runs.

- Run both checks (default):
  kishirika

- Kernel parameters only:
  kishirika --sysctl

- SELinux booleans only:
  kishirika --selinux

- Print passing checks too:
  kishirika -v

- Machine-readable output:
  kishirika --json

- Full auto-check: CVE lookup (OSV + NVD + CISA KEV), PoC search, PoC runs:
  kishirika -a
  kishirika -a --json
  NVD_API_KEY=... GITHUB_TOKEN=... kishirika -a --poc-kernel v6.1

- Interactive TUI dashboard (hardening, live auto-check, filters).
  --poc-kernel also overrides the CVE lookup version, so older kernels
  with many known CVEs can be tested from a newer host:
  kishirika -t
  kishirika -t --poc-kernel v5.11

- Save the report to a file as well:
  kishirika -o report.txt
  kishirika -a --json -o report.json

- Run one PoC in a microVM on the running kernel:
  kishirika --run-poc ./path/to/repo
  kishirika --run-poc https://github.com/owner/repo --poc-args "--count 4" --poc-log poc.json
  kishirika --run-poc ./repo --poc-kernel v5.11

Flags:
  -c, --check-hardening  kernel parameters and SELinux booleans (default)
  -p, --sysctl           kernel parameters only
  -e, --selinux          SELinux booleans only
  -v, --verbose          print passing checks
      --json             machine-readable output
  -a, --auto-check       CVE lookup by kernel version, PoC search and runs
  -t, --tui              interactive menu
  -o, --report PATH      also write the report to PATH (mode 0600)
      --min-severity LVL hide findings below info|low|medium|high|critical
      --family NAME      hardening family only: sysctl or selinux (repeatable)
  -r, --run-poc PATH|URL build and run one PoC in a virtme-ng microVM
      --poc-args ARGS    arguments passed to the PoC binary
      --poc-kernel KERN  look up KERN's CVEs and boot vng with it (e.g. v5.11)
      --poc-log PATH     write the full PoC log to a new file (mode 0600)
  -h, --help             show this help
`)
}
