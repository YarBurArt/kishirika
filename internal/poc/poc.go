// Package poc builds and runs one public kernel exploit in a virtme-ng microVM
// on the host kernel, then explains the result.
package poc

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/YarBurArt/kishirika/internal/baseline"
	"github.com/YarBurArt/kishirika/internal/host"
)

const (
	defaultTimeout = 5 * time.Minute
	maxFetchBytes  = 4 << 20
	tailLines      = 80
)

// Options configures one --run-poc run.
type Options struct {
	Source  string
	Args    string
	Kernel  string
	LogPath string
	Timeout time.Duration
	Linux   *host.Linux
}

// ExecFunc runs a command; tests replace it to skip the VM.
type ExecFunc func(ctx context.Context, dir, name string, args ...string) (stdout, stderr []byte, err error)

// FetchFunc downloads one file; tests replace it to skip the network.
type FetchFunc func(ctx context.Context, url string) ([]byte, error)

// Runner carries the test seams.
type Runner struct {
	Exec      ExecFunc
	Fetch     FetchFunc
	Rand      func() (string, error)
	Now       func() time.Time
	LookPath  func(string) (string, error)
	KVM       func() error
	MkdirTemp func(string, string) (string, error)
	OpenFile  func(string, int, os.FileMode) (io.WriteCloser, error)
	CopyFS    func(string, fs.FS) error
	ReadFile  func(string) ([]byte, error)
}

// New returns a runner wired to the real host.
func New() *Runner {
	return &Runner{
		Exec:      runExec,
		Fetch:     fetchURL,
		Rand:      nonce,
		Now:       time.Now,
		LookPath:  exec.LookPath,
		KVM:       kvmOpen,
		MkdirTemp: os.MkdirTemp,
		OpenFile:  openFile,
		CopyFS:    os.CopyFS,
		ReadFile:  os.ReadFile,
	}
}

// Run stages, builds and runs one PoC. Returned errors are local I/O failures;
// PoC failures are Outcome verdicts.
func (r *Runner) Run(ctx context.Context, o Options) (Outcome, error) {
	started := r.Now()
	out := Outcome{Source: o.Source}

	timeout := o.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	stage, cleanup, err := r.stage(ctx, o.Source)
	if err != nil {
		out = out.fail("source-error", err)
		return r.finish(out, started, o.LogPath)
	}
	defer cleanup()

	plan, err := buildPlan(stage)
	if err != nil {
		out = out.fail("unsupported-build", err)
		out.Host = r.hostSnapshot(o.Linux)
		return r.finish(out, started, o.LogPath)
	}

	if _, err := r.LookPath("vng"); err != nil {
		out = out.fail("unsupported-host", fmt.Errorf("virtme-ng (vng) not found: %w", err))
		out.Host = r.hostSnapshot(o.Linux)
		return r.finish(out, started, o.LogPath)
	}
	if err := r.KVM(); err != nil {
		out = out.fail("unsupported-host", fmt.Errorf("/dev/kvm: %w", err))
		out.Host = r.hostSnapshot(o.Linux)
		return r.finish(out, started, o.LogPath)
	}

	nonceValue, err := r.Rand()
	if err != nil {
		out = out.fail("internal-error", err)
		return r.finish(out, started, o.LogPath)
	}

	out.Host = r.hostSnapshot(o.Linux)
	out.BuildCommand = plan.command
	out.PoCName = plan.name
	out.POCArgs = strings.TrimSpace(o.Args)
	scriptPath := filepath.Join(stage, ".kishirika-run.sh")
	if err := r.writeScript(scriptPath, guestScript(plan, nonceValue, out.Host, o.Args)); err != nil {
		out = out.fail("internal-error", err)
		return r.finish(out, started, o.LogPath)
	}

	args := make([]string, 0, 16)
	args = append(args, "-r")
	if o.Kernel != "" {
		args = append(args, o.Kernel)
	}
	args = append(args, "--quiet", "-m", "512M", "--cpus", "1", "--cwd", stage, "--user", "root")
	params := bootArgs(out.Host.Cmdline)
	// vng passes panic=-1 already, so this later token wins: one panic, then
	// -no-reboot turns it into a quick VM exit.
	params = append(params, "panic=1", "reboot=t")
	args = append(args, "--append", strings.Join(params, " "))
	// Embedding the script would exceed the kernel command-line limit, so pass
	// only its path.
	args = append(args, "--exec", "sh "+scriptPath)
	out.Command = "vng " + strings.Join(args, " ")

	stdout, stderr, runErr := r.Exec(ctx, "", "vng", args...)
	out.Stderr = string(stderr)

	guest := parseGuest(stdout, nonceValue)
	out.Guest = guest.snapshot
	if guest.pocName != "" {
		out.PoCName = guest.pocName
	}
	out.RunUID = guest.runUID
	out.BuildLog = guest.buildLog
	out.PoCLog = guest.pocLog
	out.KernelLog = guest.kernelLog
	out.Diff = diffSnapshots(out.Host, guest.snapshot)

	out = classify(out, guest, runErr, ctx.Err())
	return r.finish(out, started, o.LogPath)
}

func (r *Runner) finish(out Outcome, started time.Time, logPath string) (Outcome, error) {
	if out.Verdict == "" {
		out.Verdict = "infra-error"
		out.Reason = "internal-error"
	}
	out.DurationMS = r.Now().Sub(started).Milliseconds()
	if logPath == "" {
		return out, nil
	}
	// O_EXCL so an untrusted run cannot overwrite an existing file.
	file, err := r.OpenFile(logPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return out, err
	}
	if err := writeLog(file, out); err != nil {
		_ = file.Close()
		return out, err
	}
	return out, file.Close()
}

func (o Outcome) fail(reason string, err error) Outcome {
	o.Verdict = "infra-error"
	if reason == "unsupported-build" || reason == "unsupported-host" {
		o.Verdict = "unsupported"
	}
	o.Reason = reason
	o.Vulnerability = "inconclusive"
	o.Detail = err.Error()
	o.Evidence = append(o.Evidence, err.Error())
	return o
}

func (r *Runner) hostSnapshot(linux *host.Linux) Snapshot {
	if linux == nil {
		linux = host.NewLinux()
	}
	snap := Snapshot{Sysctls: make(map[string]string)}
	snap.Kernel, _ = linux.Sysctl("kernel.osrelease")
	if raw, err := os.ReadFile(linux.Cmdline); err == nil {
		snap.Cmdline = strings.TrimSpace(string(raw))
	}
	for _, check := range baseline.Sysctl() {
		if value, err := linux.Sysctl(check.Key); err == nil {
			snap.Sysctls[check.Key] = strings.TrimSpace(value)
		}
	}
	return snap
}

func openFile(name string, flag int, mode os.FileMode) (io.WriteCloser, error) {
	return os.OpenFile(name, flag, mode)
}

func (r *Runner) writeScript(path, script string) error {
	file, err := r.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write([]byte("#!/bin/sh\n" + script)); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func runExec(ctx context.Context, dir, name string, args ...string) ([]byte, []byte, error) {
	// #nosec G204 -- name and args are built by this package, never by the PoC.
	cmd := exec.CommandContext(ctx, name, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

var httpClient = http.DefaultClient

func fetchURL(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxFetchBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFetchBytes {
		return nil, fmt.Errorf("GET %s: file larger than %d bytes", url, maxFetchBytes)
	}
	return data, nil
}

var (
	randRead = rand.Read
	kvmPath  = "/dev/kvm"
)

func nonce() (string, error) {
	raw := make([]byte, 8)
	if _, err := randRead(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

func kvmOpen() error {
	file, err := os.OpenFile(kvmPath, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	return file.Close()
}

// noncePattern keeps the PoC from guessing the result marker and faking it.
func noncePattern(n string) string { return "KISHIRIKA_RESULT=" + n + "=" }

func hasAnyPrefix(value string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if strings.HasPrefix(value, prefix) {
			return true
		}
	}
	return false
}

// sortedKeys keeps map-based output in a stable order.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
