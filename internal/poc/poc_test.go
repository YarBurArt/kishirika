package poc

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/YarBurArt/kishirika/internal/baseline"
	"github.com/YarBurArt/kishirika/internal/host"
)

func testRunner() *Runner {
	return &Runner{
		Exec:      func(context.Context, string, string, ...string) ([]byte, []byte, error) { return nil, nil, nil },
		Fetch:     func(context.Context, string) ([]byte, error) { return nil, nil },
		Rand:      func() (string, error) { return "deadbeef", nil },
		Now:       func() time.Time { return time.Unix(0, 0) },
		LookPath:  func(string) (string, error) { return "/usr/bin/vng", nil },
		KVM:       func() error { return nil },
		MkdirTemp: os.MkdirTemp,
		OpenFile: func(name string, flag int, mode os.FileMode) (io.WriteCloser, error) {
			return os.OpenFile(name, flag, mode)
		},
		CopyFS:   os.CopyFS,
		ReadFile: os.ReadFile,
	}
}

func testLinux(t *testing.T, cmdline string, sysctls map[string]string) *host.Linux {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "kernel"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "kernel", "osrelease"), []byte("6.1.0-test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for key, value := range sysctls {
		path := filepath.Join(root, filepath.FromSlash(strings.ReplaceAll(key, ".", "/")))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmdPath := filepath.Join(t.TempDir(), "cmdline")
	if err := os.WriteFile(cmdPath, []byte(cmdline), 0o600); err != nil {
		t.Fatal(err)
	}
	return &host.Linux{SysctlRoot: root, Cmdline: cmdPath}
}

func pocDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "poc.c"), []byte("int main(void){return 0;}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func consoleWith(result string) string {
	return consoleWithUID(result, "65534")
}

func consoleWithUID(result, uid string) string {
	return strings.Join([]string{
		"KISHIRIKA_GUEST_KERNEL=6.1.0-test",
		"KISHIRIKA_GUEST_UID=0",
		"KISHIRIKA_RUN_UID=" + uid,
		"KISHIRIKA_GUEST_CMDLINE=console=ttyS0 mitigations=auto virtme_hostname=x",
		"KISHIRIKA_POC_NAME=poc",
		"KISHIRIKA_START",
		"KISHIRIKA_BUILD_START",
		"built",
		"KISHIRIKA_BUILD_END=0",
		"KISHIRIKA_POC_START",
		"ran",
		"KISHIRIKA_POC_END=" + result,
		"KISHIRIKA_RESULT=deadbeef=" + result,
	}, "\n")
}

func TestRunClean(t *testing.T) {
	linux := testLinux(t, "BOOT_IMAGE=/vmlinuz root=UUID=x ro mitigations=auto console=ttyS0 quiet", nil)
	var stagePath string
	runner := testRunner()
	runner.Exec = func(_ context.Context, _ string, name string, args ...string) ([]byte, []byte, error) {
		if name != "vng" {
			return nil, nil, errors.New("unexpected command " + name)
		}
		for i, arg := range args {
			if arg == "--cwd" && i+1 < len(args) {
				stagePath = args[i+1]
			}
		}
		return []byte(consoleWith("0")), nil, nil
	}

	out, err := runner.Run(context.Background(), Options{Source: pocDir(t), Linux: linux})
	if err != nil {
		t.Fatal(err)
	}
	if out.Verdict != "ran-clean" || out.Reason != "exit-zero" || out.ExitCode != 0 {
		t.Fatalf("outcome = %+v", out)
	}
	if out.BuildCommand != "cc -std=gnu17 -O2 -pthread -o .kishirika-poc poc.c" {
		t.Fatalf("build command = %q", out.BuildCommand)
	}
	if out.Guest.Kernel != "6.1.0-test" || out.Host.Kernel != "6.1.0-test" {
		t.Fatalf("kernels: host=%q guest=%q", out.Host.Kernel, out.Guest.Kernel)
	}
	if out.Diff == nil || out.Diff.Unexpected() != 0 {
		t.Fatalf("unexpected diff: %+v", out.Diff)
	}
	if _, err := os.Stat(stagePath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stage dir %s was not cleaned: %v", stagePath, err)
	}
}

func TestRunKernelOption(t *testing.T) {
	runner := testRunner()
	var got []string
	runner.Exec = func(_ context.Context, _ string, _ string, args ...string) ([]byte, []byte, error) {
		got = args
		return []byte(consoleWith("0")), nil, nil
	}
	if _, err := runner.Run(context.Background(), Options{Source: pocDir(t), Kernel: "v5.11", Linux: testLinux(t, "", nil)}); err != nil {
		t.Fatal(err)
	}
	if len(got) < 2 || got[0] != "-r" || got[1] != "v5.11" {
		t.Fatalf("args = %v", got)
	}
}

func TestRunOutcomes(t *testing.T) {
	cases := map[string]struct {
		console  string
		runErr   error
		wantV    string
		wantR    string
		wantExit int
	}{
		"poc failed": {
			console:  consoleWith("1"),
			wantV:    "failed",
			wantR:    "poc-failed",
			wantExit: 1,
		},
		"kernel crash": {
			console:  "KISHIRIKA_START\nKISHIRIKA_BUILD_END=0\nKISHIRIKA_POC_START\nKISHIRIKA_DMESG_START\nKernel panic - not syncing: boom\nKISHIRIKA_DMESG_END\nKISHIRIKA_RESULT=deadbeef=0\n",
			wantV:    "reproduced",
			wantR:    "kernel-crash",
			wantExit: 0,
		},
		"build failed": {
			console:  "KISHIRIKA_START\nKISHIRIKA_BUILD_START\nno\nKISHIRIKA_BUILD_END=2\nKISHIRIKA_POC_START\n",
			wantV:    "failed",
			wantR:    "build-failed",
			wantExit: 2,
		},
		"no binary": {
			console:  "KISHIRIKA_START\nKISHIRIKA_BUILD_END=0\nKISHIRIKA_NO_BINARY\nKISHIRIKA_POC_END=127\nKISHIRIKA_RESULT=deadbeef=127\n",
			wantV:    "failed",
			wantR:    "no-binary",
			wantExit: 127,
		},
		"missing result": {
			console:  "KISHIRIKA_START\nKISHIRIKA_BUILD_END=0\n",
			wantV:    "reproduced",
			wantR:    "kernel-crash",
			wantExit: -1,
		},
		"boot failed": {
			console:  "",
			wantV:    "infra-error",
			wantR:    "boot-failed",
			wantExit: -1,
		},
		"ran as root": {
			console:  consoleWithUID("0", "0"),
			wantV:    "infra-error",
			wantR:    "privdrop-failed",
			wantExit: -1,
		},
		"vm error": {
			console:  "",
			runErr:   errors.New("vng exploded"),
			wantV:    "infra-error",
			wantR:    "vm-error",
			wantExit: -1,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			runner := testRunner()
			runner.Exec = func(context.Context, string, string, ...string) ([]byte, []byte, error) {
				return []byte(tc.console), nil, tc.runErr
			}
			out, err := runner.Run(context.Background(), Options{Source: pocDir(t), Linux: testLinux(t, "", nil)})
			if err != nil {
				t.Fatal(err)
			}
			if out.Verdict != tc.wantV || out.Reason != tc.wantR || out.ExitCode != tc.wantExit {
				t.Fatalf("outcome = %+v, want %s/%s/%d", out, tc.wantV, tc.wantR, tc.wantExit)
			}
		})
	}
}

func TestRunTimeout(t *testing.T) {
	runner := testRunner()
	runner.Exec = func(ctx context.Context, _ string, _ string, _ ...string) ([]byte, []byte, error) {
		<-ctx.Done()
		return nil, nil, ctx.Err()
	}
	out, err := runner.Run(context.Background(), Options{Source: pocDir(t), Timeout: time.Millisecond, Linux: testLinux(t, "", nil)})
	if err != nil {
		t.Fatal(err)
	}
	if out.Verdict != "timeout" || out.Reason != "timeout" {
		t.Fatalf("outcome = %+v", out)
	}
}

func TestRunPreflight(t *testing.T) {
	cases := map[string]struct {
		change func(*Runner)
		wantV  string
		wantR  string
	}{
		"unsupported build": {
			change: func(r *Runner) {
				r.Exec = func(context.Context, string, string, ...string) ([]byte, []byte, error) { return nil, nil, nil }
			},
			wantV: "unsupported",
			wantR: "unsupported-build",
		},
		"no vng": {
			change: func(r *Runner) { r.LookPath = func(string) (string, error) { return "", errors.New("missing") } },
			wantV:  "unsupported",
			wantR:  "unsupported-host",
		},
		"no kvm": {
			change: func(r *Runner) { r.KVM = func() error { return errors.New("no kvm") } },
			wantV:  "unsupported",
			wantR:  "unsupported-host",
		},
		"no nonce": {
			change: func(r *Runner) { r.Rand = func() (string, error) { return "", errors.New("no rand") } },
			wantV:  "infra-error",
			wantR:  "internal-error",
		},
		"script write fails": {
			change: func(r *Runner) {
				r.OpenFile = func(string, int, os.FileMode) (io.WriteCloser, error) { return nil, errors.New("open failed") }
			},
			wantV: "infra-error",
			wantR: "internal-error",
		},
		"empty source": {
			change: func(*Runner) {},
			wantV:  "infra-error",
			wantR:  "source-error",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			runner := testRunner()
			tc.change(runner)
			source := pocDir(t)
			if name == "unsupported build" {
				source = t.TempDir()
			}
			if name == "empty source" {
				source = ""
			}
			out, err := runner.Run(context.Background(), Options{Source: source, Linux: testLinux(t, "", nil)})
			if err != nil {
				t.Fatal(err)
			}
			if out.Verdict != tc.wantV || out.Reason != tc.wantR {
				t.Fatalf("outcome = %+v", out)
			}
		})
	}
}

func TestRunStageError(t *testing.T) {
	runner := testRunner()
	runner.MkdirTemp = func(string, string) (string, error) { return "", errors.New("temp failed") }
	out, err := runner.Run(context.Background(), Options{Source: "x", Linux: testLinux(t, "", nil)})
	if err != nil {
		t.Fatal(err)
	}
	if out.Verdict != "infra-error" || out.Reason != "source-error" {
		t.Fatalf("outcome = %+v", out)
	}
}

func TestRunLogFile(t *testing.T) {
	runner := testRunner()
	runner.Exec = func(context.Context, string, string, ...string) ([]byte, []byte, error) {
		return []byte(consoleWith("0")), nil, nil
	}
	logPath := filepath.Join(t.TempDir(), "poc.json")
	out, err := runner.Run(context.Background(), Options{Source: pocDir(t), LogPath: logPath, Linux: testLinux(t, "", nil)})
	if err != nil {
		t.Fatal(err)
	}
	if out.Verdict != "ran-clean" {
		t.Fatalf("outcome = %+v", out)
	}
	info, err := os.Stat(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v", info.Mode().Perm())
	}
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"verdict":"ran-clean"`) {
		t.Fatalf("log = %s", data)
	}
}

func TestRunLogFileErrors(t *testing.T) {
	runner := testRunner()
	runner.Exec = func(context.Context, string, string, ...string) ([]byte, []byte, error) {
		return []byte(consoleWith("0")), nil, nil
	}
	existing := filepath.Join(t.TempDir(), "exists")
	if err := os.WriteFile(existing, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Run(context.Background(), Options{Source: pocDir(t), LogPath: existing, Linux: testLinux(t, "", nil)}); err == nil {
		t.Fatal("expected O_EXCL error")
	}

	calls := 0
	runner.OpenFile = func(name string, flag int, mode os.FileMode) (io.WriteCloser, error) {
		calls++
		if calls == 2 {
			return failCloser{}, nil
		}
		return os.OpenFile(name, flag, mode)
	}
	if _, err := runner.Run(context.Background(), Options{Source: pocDir(t), LogPath: filepath.Join(t.TempDir(), "x"), Linux: testLinux(t, "", nil)}); err == nil {
		t.Fatal("expected write error")
	}
}

type failCloser struct{}

func (failCloser) Write([]byte) (int, error) { return 0, errors.New("write failed") }
func (failCloser) Close() error              { return nil }

func TestHostSnapshot(t *testing.T) {
	key := baseline.Sysctl()[0].Key
	linux := testLinux(t, "mitigations=auto", map[string]string{key: "7\n"})
	runner := testRunner()
	snap := runner.hostSnapshot(linux)
	if snap.Kernel != "6.1.0-test" || snap.Cmdline != "mitigations=auto" || snap.Sysctls[key] != "7" {
		t.Fatalf("snapshot = %+v", snap)
	}
	if snap := runner.hostSnapshot(nil); snap.Kernel == "" {
		t.Fatalf("real host snapshot empty: %+v", snap)
	}
}

func TestNonceAndKVM(t *testing.T) {
	oldRand, oldKVM := randRead, kvmPath
	t.Cleanup(func() { randRead, kvmPath = oldRand, oldKVM })

	randRead = func([]byte) (int, error) { return 0, errors.New("rand failed") }
	if _, err := nonce(); err == nil {
		t.Fatal("expected rand error")
	}
	randRead = oldRand
	if got, err := nonce(); err != nil || len(got) != 16 {
		t.Fatalf("nonce = %q, %v", got, err)
	}

	kvmPath = filepath.Join(t.TempDir(), "kvm")
	if err := kvmOpen(); err == nil {
		t.Fatal("expected missing kvm error")
	}
	success := filepath.Join(t.TempDir(), "kvm")
	if err := os.WriteFile(success, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	kvmPath = success
	if err := kvmOpen(); err != nil {
		t.Fatalf("kvmOpen on a readable file: %v", err)
	}
}

func TestRunExec(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	stdout, stderr, err := runExec(ctx, dir, "sh", "-c", "printf out; printf err >&2; pwd; exit 3")
	if err == nil || !strings.Contains(string(stdout), "out") || !strings.Contains(string(stdout), dir) {
		t.Fatalf("stdout=%q stderr=%q err=%v", stdout, stderr, err)
	}
	if !strings.Contains(string(stderr), "err") {
		t.Fatalf("stderr = %q", stderr)
	}

	timeoutCtx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if _, _, err := runExec(timeoutCtx, "", "sleep", "5"); err == nil {
		t.Fatal("expected timeout error")
	}
}

func TestFetchURL(t *testing.T) {
	oldClient := httpClient
	t.Cleanup(func() { httpClient = oldClient })

	client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Body: io.NopCloser(strings.NewReader("hello"))}, nil
	})}
	httpClient = client
	data, err := fetchURL(context.Background(), "https://example.com/a.c")
	if err != nil || string(data) != "hello" {
		t.Fatalf("data=%q err=%v", data, err)
	}

	httpClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusNotFound, Status: "404 Not Found", Body: io.NopCloser(strings.NewReader(""))}, nil
	})}
	if _, err := fetchURL(context.Background(), "https://example.com/a.c"); err == nil {
		t.Fatal("expected status error")
	}

	httpClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Body: io.NopCloser(strings.NewReader(strings.Repeat("x", maxFetchBytes+1)))}, nil
	})}
	if _, err := fetchURL(context.Background(), "https://example.com/a.c"); err == nil {
		t.Fatal("expected size error")
	}

	httpClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("dial failed")
	})}
	if _, err := fetchURL(context.Background(), "https://example.com/a.c"); err == nil {
		t.Fatal("expected dial error")
	}

	httpClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Body: io.NopCloser(errReader{})}, nil
	})}
	if _, err := fetchURL(context.Background(), "https://example.com/a.c"); err == nil {
		t.Fatal("expected read error")
	}

	httpClient = oldClient
	if _, err := fetchURL(context.Background(), "://bad"); err == nil {
		t.Fatal("expected request error")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }

func TestNewAndFinishDefaults(t *testing.T) {
	runner := New()
	if runner.Exec == nil || runner.Fetch == nil || runner.Rand == nil || runner.Now == nil ||
		runner.LookPath == nil || runner.KVM == nil || runner.MkdirTemp == nil || runner.OpenFile == nil ||
		runner.CopyFS == nil || runner.ReadFile == nil {
		t.Fatal("New left a seam nil")
	}
	out, err := runner.finish(Outcome{}, time.Unix(0, 0), "")
	if err != nil || out.Verdict != "infra-error" || out.Reason != "internal-error" {
		t.Fatalf("finish = %+v, %v", out, err)
	}
	file, err := openFile(filepath.Join(t.TempDir(), "log"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestSortedKeys(t *testing.T) {
	keys := sortedKeys(map[string]string{"b": "", "a": ""})
	if len(keys) != 2 || keys[0] != "a" || keys[1] != "b" {
		t.Fatalf("keys = %v", keys)
	}
}

type closeFail struct{}

func (closeFail) Write(p []byte) (int, error) { return len(p), nil }
func (closeFail) Close() error                { return errors.New("close failed") }

func TestWriteScriptErrors(t *testing.T) {
	runner := testRunner()
	path := filepath.Join(t.TempDir(), "script")
	runner.OpenFile = func(string, int, os.FileMode) (io.WriteCloser, error) { return failCloser{}, nil }
	if err := runner.writeScript(path, "true\n"); err == nil {
		t.Fatal("expected write error")
	}
	runner.OpenFile = func(string, int, os.FileMode) (io.WriteCloser, error) { return closeFail{}, nil }
	if err := runner.writeScript(path, "true\n"); err == nil {
		t.Fatal("expected close error")
	}
}
