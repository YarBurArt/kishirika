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

	"github.com/YarBurArt/kishirika/internal/baseline"
	"github.com/YarBurArt/kishirika/internal/check"
	"github.com/YarBurArt/kishirika/internal/check/selinux"
	"github.com/YarBurArt/kishirika/internal/check/sysctl"
	"github.com/YarBurArt/kishirika/internal/host"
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
	return runWithPoc(args, stdout, stderr, linux, func(ctx context.Context, o poc.Options) (poc.Outcome, error) {
		return poc.New().Run(ctx, o)
	})
}

type pocRunner func(context.Context, poc.Options) (poc.Outcome, error)

func runWithPoc(args []string, stdout, stderr io.Writer, linux *host.Linux, runPoc pocRunner) int {
	for _, arg := range args {
		if arg == "-h" || arg == "--help" || arg == "help" {
			usage(stdout)
			return exitClean
		}
	}

	fs := flag.NewFlagSet("kishirika", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { usage(stderr) }

	var both, params, selinuxOnly, verbose bool
	fs.BoolVar(&both, "check-hardening", false, "")
	fs.BoolVar(&both, "c", false, "")
	fs.BoolVar(&params, "sysctl", false, "")
	fs.BoolVar(&params, "p", false, "")
	fs.BoolVar(&selinuxOnly, "selinux", false, "")
	fs.BoolVar(&selinuxOnly, "e", false, "")
	fs.BoolVar(&verbose, "verbose", false, "")
	fs.BoolVar(&verbose, "v", false, "")
	asJSON := fs.Bool("json", false, "")
	pocSource := fs.String("run-poc", "", "")
	fs.StringVar(pocSource, "r", "", "")
	pocArgs := fs.String("poc-args", "", "")
	pocKernel := fs.String("poc-kernel", "", "")
	pocLog := fs.String("poc-log", "", "")

	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "kishirika: unexpected argument %q\n\n", fs.Arg(0))
		usage(stderr)
		return exitUsage
	}
	if (*pocLog != "" || *pocArgs != "" || *pocKernel != "") && *pocSource == "" {
		fmt.Fprintln(stderr, "kishirika: --poc-log, --poc-args and --poc-kernel need --run-poc/-r")
		fmt.Fprintln(stderr)
		usage(stderr)
		return exitUsage
	}
	if strings.ContainsAny(*pocArgs, "\r\n") {
		fmt.Fprintln(stderr, "kishirika: --poc-args must be a single line")
		return exitUsage
	}
	if *pocSource != "" {
		return runPocOnce(*pocSource, *pocArgs, *pocKernel, *pocLog, *asJSON, stdout, stderr, linux, runPoc)
	}

	wantSysctl, wantSelinux := params, selinuxOnly
	if both || (!wantSysctl && !wantSelinux) {
		wantSysctl, wantSelinux = true, true
	}

	info := linux.Info()

	var res check.Result

	// the two families share nothing but the reader, so they run side by side
	jobs := make([]func() check.Family, 0, 2)
	if wantSysctl {
		jobs = append(jobs, func() check.Family {
			return family(linux.SysctlAvailable(), linux.SysctlRoot, "procfs", sysctl.Family,
				func() []check.Finding { return sysctl.Evaluate(baseline.Sysctl(), linux) })
		})
	}
	if wantSelinux {
		jobs = append(jobs, func() check.Family {
			// the state findings stand without selinuxfs, which is exactly the
			// case where the kernel booted without SELinux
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

	opt := report.Options{ToolVersion: toolVersion, Verbose: verbose, Now: time.Now()}

	var err error
	if *asJSON {
		err = report.JSON(stdout, res, info, opt)
	} else {
		err = report.Text(stdout, res, info, opt)
	}
	if err != nil {
		fmt.Fprintf(stderr, "kishirika: %v\n", err)
		return exitUsage
	}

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

for now just checks Kernel parameters and SELinux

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
  -r, --run-poc PATH|URL build and run one PoC in a virtme-ng microVM
      --poc-args ARGS    arguments passed to the PoC binary
      --poc-kernel KERN  boot vng with KERN (e.g. v5.11) instead of the host kernel
      --poc-log PATH     write the full PoC log to a new file (mode 0600)
  -h, --help             show this help
`)
}
