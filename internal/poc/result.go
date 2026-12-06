package poc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"regexp"
	"strings"
)

// Outcome explains one run. The log fields are complete; Text and JSON show
// tails, and --poc-log keeps everything.
type Outcome struct {
	Source        string     `json:"source"`
	Verdict       string     `json:"verdict"`
	Vulnerability string     `json:"vulnerability"`
	Signal        []string   `json:"signal,omitempty"`
	Reason        string     `json:"reason"`
	Detail        string     `json:"detail,omitempty"`
	ExitCode      int        `json:"exit_code"`
	DurationMS    int64      `json:"duration_ms"`
	BuildCommand  string     `json:"build_command,omitempty"`
	POCArgs       string     `json:"poc_args,omitempty"`
	Command       string     `json:"command,omitempty"`
	PoCName       string     `json:"poc_name,omitempty"`
	RunUID        string     `json:"run_uid,omitempty"`
	Host          Snapshot   `json:"host"`
	Guest         Snapshot   `json:"guest"`
	Diff          *ParamDiff `json:"param_diff,omitempty"`
	Evidence      []string   `json:"evidence,omitempty"`
	BuildLog      string     `json:"build_log,omitempty"`
	PoCLog        string     `json:"poc_log,omitempty"`
	KernelLog     string     `json:"kernel_log,omitempty"`
	Stderr        string     `json:"stderr,omitempty"`
}

var (
	negativeVuln = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\bnot\s+patched\b`),
		regexp.MustCompile(`(?i)\bunpatched\b`),
		regexp.MustCompile(`(?i)\bnot\s+mitigated\b`),
		regexp.MustCompile(`(?i)\bunmitigated\b`),
	}
	safeSignals = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\bnot\s+vulnerable\b`),
		regexp.MustCompile(`(?i)\bnot\s+affected\b`),
		regexp.MustCompile(`(?i)\bunaffected\b`),
		regexp.MustCompile(`(?i)\bpatched\b`),
		regexp.MustCompile(`(?i)\bmitigated\b`),
		regexp.MustCompile(`(?i)\bnot\s+exploitable\b`),
		regexp.MustCompile(`(?i)\bexploit\s+(failed|blocked)\b`),
		regexp.MustCompile(`(?i)pkexec\s+--version`),
		regexp.MustCompile(`(?i)see\s+the\s+pkexec\s+manual`),
		regexp.MustCompile(`(?i)mitigation\s+active`),
	}
	vulnPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\bvulnerable\b`),
		regexp.MustCompile(`(?i)\baffected\b`),
		regexp.MustCompile(`(?i)\bexploitable\b`),
		regexp.MustCompile(`(?i)\bexploit\s+(succeeded|success|worked)\b`),
		regexp.MustCompile(`(?i)\bpwned\b`),
		regexp.MustCompile(`(?i)\broot\s+shell\b`),
		regexp.MustCompile(`(?i)\buid=0\b`),
		regexp.MustCompile(`(?i)\beuid=0\b`),
		regexp.MustCompile(`(?i)\broot@`),
		regexp.MustCompile(`(?i)\broot\s+achieved\b`),
		regexp.MustCompile(`(?i)\bgot\s+root\b`),
		regexp.MustCompile(`(?i)exploit\s+completed`),
	}
)

func lineSignal(line string) string {
	for _, pattern := range negativeVuln {
		if pattern.MatchString(line) {
			return "vulnerable"
		}
	}
	for _, pattern := range safeSignals {
		if pattern.MatchString(line) {
			return "not-vulnerable"
		}
	}
	for _, pattern := range vulnPatterns {
		if pattern.MatchString(line) {
			return "vulnerable"
		}
	}
	return ""
}

// vulnSignals reads the PoC's own verdict because its exit code can mean
// either outcome.
func vulnSignals(text string) (string, []string) {
	var safe, vulnerable []string
	for len(text) > 0 {
		line := text
		if index := strings.IndexByte(text, '\n'); index >= 0 {
			line, text = text[:index], text[index+1:]
		} else {
			text = ""
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		switch lineSignal(line) {
		case "not-vulnerable":
			safe = append(safe, line)
		case "vulnerable":
			vulnerable = append(vulnerable, line)
		}
		if len(safe)+len(vulnerable) == 8 {
			break
		}
	}
	switch {
	case len(vulnerable) > 0 && len(safe) == 0:
		return "vulnerable", vulnerable
	case len(safe) > 0 && len(vulnerable) == 0:
		return "not-vulnerable", safe
	case len(safe) > 0:
		return "inconclusive", append(safe, vulnerable...)
	default:
		return "", nil
	}
}

var (
	usagePattern = regexp.MustCompile(`(?im)^\s*usage:`)
	helpPattern  = regexp.MustCompile(`--help\b`)
)

// helpEvidence finds a PoC that printed usage instead of running. The name
// check stops pkexec's help from counting as this PoC asking for arguments.
func helpEvidence(text, name string) []string {
	hasHelp := helpPattern.MatchString(text) || usagePattern.MatchString(text)
	if !hasHelp {
		return nil
	}
	if name != "" && !strings.Contains(text, name) {
		return nil
	}
	var evidence []string
	for _, line := range strings.Split(text, "\n") {
		if helpPattern.MatchString(line) || usagePattern.MatchString(line) {
			evidence = append(evidence, strings.TrimSpace(line))
		}
		if len(evidence) == 8 {
			break
		}
	}
	return evidence
}

var crashPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)kernel panic`),
	regexp.MustCompile(`(?i)Oops:`),
	regexp.MustCompile(`(?i)\bBUG:`),
	regexp.MustCompile(`(?i)KASAN`),
	regexp.MustCompile(`(?i)general protection fault`),
	regexp.MustCompile(`(?i)segfault`),
}

func crashEvidence(console string) []string {
	lines := strings.Split(console, "\n")
	var evidence []string
	for i, line := range lines {
		for _, pattern := range crashPatterns {
			if !pattern.MatchString(line) {
				continue
			}
			end := min(i+3, len(lines))
			evidence = append(evidence, lines[i:end]...)
			break
		}
		if len(evidence) >= 12 {
			return evidence[:12]
		}
	}
	return evidence
}

func classify(out Outcome, guest guestData, runErr, ctxErr error) Outcome {
	if crashes := crashEvidence(out.KernelLog); len(crashes) > 0 {
		out.Verdict = "reproduced"
		out.Reason = "kernel-crash"
		out.Detail = "the guest kernel printed a crash signature"
		out.ExitCode = firstInt(guest.pocRC, guest.resultRC)
		out.Vulnerability = "vulnerable"
		out.Signal = []string{"kernel crash signature"}
		out.Evidence = append(out.Evidence, crashes...)
		return out
	}
	if errors.Is(ctxErr, context.DeadlineExceeded) {
		out.Verdict = "timeout"
		out.Reason = "timeout"
		out.ExitCode = -1
		out.Detail = "the VM did not finish before the timeout"
		out.Vulnerability = "inconclusive"
		out.Evidence = append(out.Evidence, tailBytes(guest.console, 10)...)
		out.Evidence = append(out.Evidence, tail(guest.pocLog, 10)...)
		return out
	}
	if runErr != nil && !isExitError(runErr) {
		out.Verdict = "infra-error"
		out.Reason = "vm-error"
		out.ExitCode = -1
		out.Detail = runErr.Error()
		out.Vulnerability = "inconclusive"
		out.Evidence = append(out.Evidence, tail(out.Stderr, 10)...)
		return out
	}
	if guest.sawStart && guest.runUID != "" && guest.runUID != "65534" {
		out.Verdict = "infra-error"
		out.Reason = "privdrop-failed"
		out.ExitCode = -1
		out.Detail = "the PoC did not run as the unprivileged nobody user; LPE results would be meaningless"
		out.Vulnerability = "inconclusive"
		out.Evidence = append(out.Evidence, "run uid: "+valueOr(guest.runUID, "unknown"))
		return out
	}
	if !guest.sawStart {
		out.Verdict = "infra-error"
		out.Reason = "boot-failed"
		out.ExitCode = -1
		out.Detail = "the guest never reached the PoC start marker"
		out.Vulnerability = "inconclusive"
		out.Evidence = append(out.Evidence, tail(out.Stderr, 10)...)
		out.Evidence = append(out.Evidence, tailBytes(guest.console, 10)...)
		return out
	}
	if guest.buildRC != nil && *guest.buildRC != 0 {
		out.Verdict = "failed"
		out.Reason = "build-failed"
		out.ExitCode = *guest.buildRC
		out.Detail = "the PoC did not build inside the VM"
		out.Vulnerability = "inconclusive"
		out.Evidence = append(out.Evidence, tail(guest.buildLog, 20)...)
		out.Evidence = append(out.Evidence, tail(out.Stderr, 20)...)
		return out
	}
	if guest.noBinary {
		out.Verdict = "failed"
		out.Reason = "no-binary"
		out.ExitCode = 127
		out.Detail = "the build produced no executable the guest could find"
		out.Vulnerability = "inconclusive"
		out.Evidence = append(out.Evidence, tail(guest.buildLog, 10)...)
		return out
	}
	if guest.postRoot {
		out.Verdict = "reproduced"
		out.Reason = "root-proof"
		out.ExitCode = firstInt(guest.pocRC, guest.resultRC)
		out.Detail = "root access was observed after the PoC ran (empty root password or setuid helper)"
		out.Vulnerability = "vulnerable"
		out.Signal = []string{"root proof after the PoC"}
		return out
	}
	if len(guest.fsChanged) > 0 {
		out.Verdict = "reproduced"
		out.Reason = "fs-changed"
		out.ExitCode = firstInt(guest.pocRC, guest.resultRC)
		out.Detail = "sensitive system files changed after the PoC ran"
		out.Vulnerability = "vulnerable"
		for _, file := range guest.fsChanged {
			out.Signal = append(out.Signal, "changed: "+file)
		}
		return out
	}
	if guest.resultRC == nil {
		// vng sends the boot console to /dev/null. If the guest reached the
		// PoC and the VM ended before the result marker, treat that as a panic
		// even when QEMU exits cleanly.
		out.Verdict = "reproduced"
		out.Reason = "kernel-crash"
		out.ExitCode = firstInt(guest.pocRC)
		out.Detail = "the guest started the PoC but the VM ended before the result marker (fatal kernel fault is the likely cause)"
		out.Vulnerability = "vulnerable"
		out.Signal = []string{"VM ended before the result marker"}
		out.Evidence = append(out.Evidence, tail(out.Stderr, 10)...)
		out.Evidence = append(out.Evidence, tail(guest.pocLog, 10)...)
		return out
	}
	out.ExitCode = *guest.resultRC
	text := guest.pocLog
	if out.Stderr != "" {
		text += "\n" + out.Stderr
	}
	attachVulnerability(&out, text)
	if hint := helpEvidence(text, out.PoCName); len(hint) > 0 {
		out.Verdict = "failed"
		out.Reason = "incorrect-params"
		out.Detail = "the PoC printed its help/usage text, so it did not run the exploit; pass the arguments it needs with --poc-args"
		if out.POCArgs != "" {
			out.Detail = "the PoC printed its help/usage text; the supplied --poc-args may be wrong or missing required flags"
		}
		out.Vulnerability = "inconclusive"
		out.Evidence = append(out.Evidence, hint...)
		return out
	}
	if out.ExitCode == 0 {
		out.Verdict = "ran-clean"
		out.Reason = "exit-zero"
		out.Detail = "the PoC ran to completion without a crash signature"
		return out
	}
	out.Verdict = "failed"
	out.Reason = "poc-failed"
	out.Detail = "the PoC exited non-zero inside the VM"
	out.Evidence = append(out.Evidence, tail(guest.pocLog, 20)...)
	return out
}

// attachVulnerability uses the PoC's own conclusion; the exit code cannot
// answer "am I vulnerable".
func attachVulnerability(out *Outcome, text string) {
	verdict, evidence := vulnSignals(text)
	out.Signal = evidence
	switch verdict {
	case "vulnerable":
		out.Vulnerability = "vulnerable"
	case "not-vulnerable":
		out.Vulnerability = "not-vulnerable"
	case "inconclusive":
		out.Vulnerability = "inconclusive"
		out.Detail += " (the PoC output contains conflicting verdicts)"
	default:
		out.Vulnerability = "inconclusive"
		out.Detail += " (the PoC output has no explicit vulnerability verdict)"
	}
}

func isExitError(err error) bool {
	var exitErr *exec.ExitError
	return errors.As(err, &exitErr)
}

func firstInt(values ...*int) int {
	for _, value := range values {
		if value != nil {
			return *value
		}
	}
	return -1
}

func tail(text string, lines int) []string {
	text = strings.TrimRight(text, "\n")
	if text == "" || lines <= 0 {
		return nil
	}
	start, seen := 0, 0
	for index := len(text) - 1; index >= 0; index-- {
		if text[index] != '\n' {
			continue
		}
		seen++
		if seen == lines {
			start = index + 1
			break
		}
	}
	return strings.Split(text[start:], "\n")
}

func tailBytes(data []byte, lines int) []string {
	data = bytes.TrimRight(data, "\n")
	if len(data) == 0 || lines <= 0 {
		return nil
	}
	start, seen := 0, 0
	for index := len(data) - 1; index >= 0; index-- {
		if data[index] != '\n' {
			continue
		}
		seen++
		if seen == lines {
			start = index + 1
			break
		}
	}
	parts := bytes.Split(data[start:], []byte{'\n'})
	out := make([]string, len(parts))
	for index, part := range parts {
		out[index] = string(part)
	}
	return out
}

// Text writes the human report.
func Text(w io.Writer, out Outcome) error {
	var b strings.Builder
	fmt.Fprintf(&b, "poc: %s\n", out.Source)
	fmt.Fprintf(&b, "vulnerability: %s\n", valueOr(out.Vulnerability, "inconclusive"))
	for index, signal := range out.Signal {
		if index == 0 {
			fmt.Fprintf(&b, "signal: %s\n", signal)
			continue
		}
		fmt.Fprintf(&b, "        %s\n", signal)
	}
	fmt.Fprintf(&b, "run: %s (%s), exit %d, %dms\n", out.Verdict, out.Reason, out.ExitCode, out.DurationMS)
	if out.Detail != "" {
		fmt.Fprintf(&b, "why: %s\n", out.Detail)
	}
	fmt.Fprintf(&b, "host kernel: %s\n", valueOr(out.Host.Kernel, "unknown"))
	fmt.Fprintf(&b, "guest kernel: %s\n", valueOr(out.Guest.Kernel, "not reached"))
	if out.BuildCommand != "" {
		fmt.Fprintf(&b, "build: %s\n", out.BuildCommand)
	}
	if out.POCArgs != "" {
		fmt.Fprintf(&b, "poc args: %s\n", out.POCArgs)
	}
	if out.Diff != nil {
		unexpected := out.Diff.Unexpected()
		fmt.Fprintf(&b, "param diff: %d unexpected, %d expected VM-only\n", unexpected, len(out.Diff.Cmdline)+len(out.Diff.Sysctl)-unexpected)
		for _, group := range []struct {
			name    string
			changes []Change
		}{{"cmdline", out.Diff.Cmdline}, {"sysctl", out.Diff.Sysctl}} {
			for _, change := range group.changes {
				if change.Expected {
					continue
				}
				fmt.Fprintf(&b, "  %s %s: host=%q guest=%q\n", group.name, change.Key, change.Host, change.Guest)
			}
		}
	}
	if len(out.Evidence) > 0 {
		b.WriteString("evidence:\n")
		for _, line := range out.Evidence {
			fmt.Fprintf(&b, "  %s\n", line)
		}
	}
	if _, err := io.WriteString(w, b.String()); err != nil {
		return err
	}
	return nil
}

// JSON writes the machine report with capped log tails.
func JSON(w io.Writer, out Outcome) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(capped(out))
}

func capped(out Outcome) Outcome {
	out.BuildLog = strings.Join(tail(out.BuildLog, tailLines), "\n")
	out.PoCLog = strings.Join(tail(out.PoCLog, tailLines), "\n")
	out.KernelLog = strings.Join(tail(out.KernelLog, tailLines), "\n")
	return out
}

func writeLog(w io.Writer, out Outcome) error {
	return json.NewEncoder(w).Encode(out)
}

func valueOr(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}
