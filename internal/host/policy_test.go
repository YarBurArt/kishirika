package host

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestKernelBaseVersion(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "kernel"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "kernel", "osrelease"), []byte("6.8.0-45-generic\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	l := &Linux{SysctlRoot: root}
	version, major, ok := l.KernelBaseVersion()
	if !ok || version != "6.8.0" || major != "6" {
		t.Fatalf("got %q %q %v", version, major, ok)
	}
}

func TestPolicyTools(t *testing.T) {
	l := &Linux{
		LookPath: func(name string) (string, error) { return "/usr/bin/" + name, nil },
		Exec: func(_ context.Context, name string, _ ...string) ([]byte, []byte, error) {
			switch name {
			case "semodule":
				return []byte("Module Name Status\nunconfined module\nbase module\n"), nil, nil
			case "semanage":
				return []byte("Permissive domains:\nfoo_t\nbar_t\n"), nil, nil
			}
			return nil, nil, nil
		},
	}
	mods, err := l.PolicyModules(context.Background())
	if err != nil || strings.Join(mods, ",") != "unconfined,base" {
		t.Fatalf("modules = %v err=%v", mods, err)
	}
	domains, err := l.PermissiveDomains(context.Background())
	if err != nil || strings.Join(domains, ",") != "foo_t,bar_t" {
		t.Fatalf("domains = %v err=%v", domains, err)
	}
}

func TestPolicyToolMissing(t *testing.T) {
	l := &Linux{LookPath: func(string) (string, error) { return "", os.ErrNotExist }}
	if _, err := l.PolicyModules(context.Background()); err != ErrAbsent {
		t.Fatalf("err = %v, want ErrAbsent", err)
	}
}
