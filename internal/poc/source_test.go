package poc

import (
	"context"
	"errors"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStageLocal(t *testing.T) {
	runner := testRunner()

	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "poc.c"), []byte("int main(void){return 0;}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir, cleanup, err := runner.stage(context.Background(), src)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "poc.c")); err != nil {
		t.Fatal(err)
	}
	cleanup()
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stage dir still exists: %v", err)
	}

	single := filepath.Join(t.TempDir(), "single.c")
	if err := os.WriteFile(single, []byte("int main(void){return 0;}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir, cleanup, err = runner.stage(context.Background(), single)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if _, err := os.Stat(filepath.Join(dir, "poc.c")); err != nil {
		t.Fatal(err)
	}
}

func TestStageErrors(t *testing.T) {
	cases := map[string]struct {
		source func(t *testing.T) string
		runner func(*Runner)
	}{
		"empty": {source: func(*testing.T) string { return "  " }},
		"not c file": {
			source: func(t *testing.T) string {
				path := filepath.Join(t.TempDir(), "poc.txt")
				if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
				return path
			},
		},
		"bad stat": {source: func(*testing.T) string { return "\x00" }},
		"bad url":  {source: func(*testing.T) string { return "https://[::1" }},
		"http url": {source: func(*testing.T) string { return "http://example.com/repo" }},
		"empty host": {
			source: func(*testing.T) string { return "https:///repo" },
		},
		"single segment": {
			source: func(*testing.T) string { return "https://example.com/repo" },
		},
		"copy fails": {
			source: func(t *testing.T) string { return t.TempDir() },
			runner: func(r *Runner) { r.CopyFS = func(string, fs.FS) error { return errors.New("copy failed") } },
		},
		"read fails": {
			source: func(t *testing.T) string {
				path := filepath.Join(t.TempDir(), "poc.c")
				if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
				return path
			},
			runner: func(r *Runner) { r.ReadFile = func(string) ([]byte, error) { return nil, errors.New("read failed") } },
		},
		"temp dir fails": {
			source: func(t *testing.T) string { return t.TempDir() },
			runner: func(r *Runner) {
				r.MkdirTemp = func(string, string) (string, error) { return "", errors.New("temp failed") }
			},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			runner := testRunner()
			if tc.runner != nil {
				tc.runner(runner)
			}
			dir, cleanup, err := runner.stage(context.Background(), tc.source(t))
			if cleanup != nil {
				cleanup()
			}
			if err == nil {
				t.Fatalf("dir=%q, expected an error", dir)
			}
			if dir != "" {
				t.Fatalf("dir = %q alongside an error", dir)
			}
		})
	}
}

func TestStageFetch(t *testing.T) {
	runner := testRunner()
	runner.Fetch = func(context.Context, string) ([]byte, error) { return []byte("int main(void){return 0;}\n"), nil }
	dir, cleanup, err := runner.stage(context.Background(), "https://example.com/x.c")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if _, err := os.Stat(filepath.Join(dir, "poc.c")); err != nil {
		t.Fatal(err)
	}

	runner.Fetch = func(context.Context, string) ([]byte, error) { return nil, errors.New("fetch failed") }
	if _, _, err := runner.stage(context.Background(), "https://example.com/x.c"); err == nil {
		t.Fatal("expected fetch error")
	}

	// A temp "dir" that is really a file makes the write fail.
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	runner.Fetch = func(context.Context, string) ([]byte, error) { return []byte("x"), nil }
	runner.MkdirTemp = func(string, string) (string, error) { return file, nil }
	if _, _, err := runner.stage(context.Background(), "https://example.com/x.c"); err == nil {
		t.Fatal("expected write error")
	}
}

func TestStageClone(t *testing.T) {
	runner := testRunner()
	runner.Exec = func(_ context.Context, _ string, name string, args ...string) ([]byte, []byte, error) {
		if name != "git" || args[0] != "clone" {
			t.Fatalf("unexpected exec %s %v", name, args)
		}
		return nil, nil, os.WriteFile(filepath.Join(args[5], "poc.c"), []byte("int main(void){return 0;}\n"), 0o600)
	}
	dir, cleanup, err := runner.stage(context.Background(), "https://github.com/o/r")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if _, err := os.Stat(filepath.Join(dir, "poc.c")); err != nil {
		t.Fatal(err)
	}

	runner.Exec = func(context.Context, string, string, ...string) ([]byte, []byte, error) {
		return nil, []byte("fatal: nope"), errors.New("exit 128")
	}
	if _, _, err := runner.stage(context.Background(), "https://github.com/o/r"); err == nil {
		t.Fatal("expected clone error")
	}
}

func TestBuildPlan(t *testing.T) {
	cases := map[string]struct {
		files []string
		want  string
		err   bool
	}{
		"makefile":    {files: []string{"Makefile"}, want: "make"},
		"gnumake":     {files: []string{"GNUmakefile"}, want: "make"},
		"make cc":     {files: []string{"Makefile"}, want: "make CC=\"musl-gcc -std=gnu17\""},
		"script":      {files: []string{"build.sh"}, want: "sh build.sh"},
		"compile":     {files: []string{"compile.sh"}, want: "sh compile.sh"},
		"readme":      {files: []string{"README.md", "CVE-2022-2586.c"}, want: "gcc CVE-2022-2586.c -o exploit -lmnl -lnftnl -no-pie -lpthread"},
		"python":      {files: []string{"exploit.py"}, want: "true"},
		"uppercase":   {files: []string{"POC.C"}, want: "cc -std=gnu17 -O2 -pthread -o .kishirika-poc POC.C"},
		"c sources":   {files: []string{"b.c", "a.c"}, want: "cc -std=gnu17 -O2 -pthread -o .kishirika-poc a.c b.c"},
		"unsafe":      {files: []string{"bad name.c"}, err: true},
		"none":        {files: []string{"README"}, err: true},
		"subdir only": {files: []string{"sub/"}, err: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for _, file := range tc.files {
				path := filepath.Join(dir, file)
				if file == "sub/" {
					if err := os.Mkdir(path, 0o755); err != nil {
						t.Fatal(err)
					}
					continue
				}
				content := []byte("x")
				switch file {
				case "README.md":
					content = []byte("```\ngcc exploit.c -o exploit -lmnl -lnftnl -no-pie -lpthread\n```\n")
				default:
					if strings.Contains(tc.want, "musl-gcc") && file == "Makefile" {
						content = []byte("CC = musl-gcc\nCFLAGS = -Wall\nall:\n")
					}
				}
				if err := os.WriteFile(path, content, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := buildPlan(dir)
			if (err != nil) != tc.err {
				t.Fatalf("err = %v", err)
			}
			if !tc.err && got.command != tc.want {
				t.Fatalf("plan = %q, want %q", got.command, tc.want)
			}
		})
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.c"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := fixSourceName(dir, "gcc a.c -o a", []string{"a.c"}); got != "gcc a.c -o a" {
		t.Fatalf("kept source = %q", got)
	}
	if got := fixSourceName(dir, "gcc a.c -o a", nil); got != "gcc a.c -o a" {
		t.Fatalf("multi source = %q", got)
	}
	if _, err := buildPlan(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("expected ReadDir error")
	}
}

func TestSplitRepoURL(t *testing.T) {
	cases := map[string]struct {
		repo, subdir, ref string
		ok                bool
	}{
		"repo":   {"https://github.com/o/r", "", "", true},
		"dotgit": {"https://github.com/o/r", "", "", true},
		"subdir": {"https://github.com/o/r", "poc", "", true},
		"tree":   {"https://github.com/o/r", "poc/sub", "main", true},
		"bad":    {"", "", "", false},
		"dotdot": {"", "", "", false},
		"http":   {"", "", "", false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			source := map[string]string{
				"repo":   "https://github.com/o/r",
				"dotgit": "https://github.com/o/r.git",
				"subdir": "https://github.com/o/r/poc",
				"tree":   "https://github.com/o/r/tree/main/poc/sub",
				"bad":    "https://github.com/o",
				"dotdot": "https://github.com/o/r/../x",
				"http":   "http://github.com/o/r",
			}[name]
			parsed, err := url.Parse(source)
			if err != nil {
				t.Fatal(err)
			}
			repo, subdir, ref, ok := splitRepoURL(parsed)
			if repo != tc.repo || subdir != tc.subdir || ref != tc.ref || ok != tc.ok {
				t.Fatalf("got %q %q %q %v", repo, subdir, ref, ok)
			}
		})
	}
}

func TestStageTreeErrors(t *testing.T) {
	runner := testRunner()
	calls := 0
	runner.MkdirTemp = func(_, pattern string) (string, error) {
		calls++
		if calls == 2 {
			return "", errors.New("clone temp failed")
		}
		return os.MkdirTemp("", pattern)
	}
	if _, _, err := runner.stage(context.Background(), "https://github.com/o/r/tree/main/poc"); err == nil {
		t.Fatal("expected clone temp error")
	}

	runner = testRunner()
	runner.Exec = func(_ context.Context, _ string, _ string, args ...string) ([]byte, []byte, error) {
		return nil, nil, os.MkdirAll(filepath.Join(args[len(args)-1], "poc"), 0o755)
	}
	runner.CopyFS = func(string, fs.FS) error { return errors.New("copy failed") }
	if _, _, err := runner.stage(context.Background(), "https://github.com/o/r/tree/main/poc"); err == nil {
		t.Fatal("expected copy error")
	}
}

func TestStageTreeURL(t *testing.T) {
	runner := testRunner()
	runner.Exec = func(_ context.Context, _ string, _ string, args ...string) ([]byte, []byte, error) {
		cloneDir := args[len(args)-1]
		if err := os.MkdirAll(filepath.Join(cloneDir, "fragnesia"), 0o755); err != nil {
			return nil, nil, err
		}
		return nil, nil, os.WriteFile(filepath.Join(cloneDir, "fragnesia", "poc.c"), []byte("int main(void){return 0;}\n"), 0o600)
	}
	dir, cleanup, err := runner.stage(context.Background(), "https://github.com/v12-security/pocs/tree/main/fragnesia")
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if _, err := os.Stat(filepath.Join(dir, "poc.c")); err != nil {
		t.Fatal(err)
	}
}
