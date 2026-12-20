package selinux

import (
	"context"
	"testing"

	"github.com/YarBurArt/kishirika/internal/check"
	"github.com/YarBurArt/kishirika/internal/host"
)

type fakePolicyReader struct {
	modules    []string
	modulesErr error
	domains    []string
	domainsErr error
}

func (f fakePolicyReader) PolicyModules(context.Context) ([]string, error) {
	return f.modules, f.modulesErr
}

func (f fakePolicyReader) PermissiveDomains(context.Context) ([]string, error) {
	return f.domains, f.domainsErr
}

func TestPolicy(t *testing.T) {
	cases := map[string]struct {
		reader     fakePolicyReader
		want       [2]check.Status
		wantSev    [2]check.Severity
		wantActual [2]string
		wantReason [2]string
	}{
		"unconfined loaded fails, no permissive passes": {
			reader:     fakePolicyReader{modules: []string{"base", "unconfined"}},
			want:       [2]check.Status{check.Fail, check.Pass},
			wantSev:    [2]check.Severity{check.Medium, check.High},
			wantActual: [2]string{"loaded", "none"},
		},
		"unconfined absent passes": {
			reader:     fakePolicyReader{modules: []string{"base"}},
			want:       [2]check.Status{check.Pass, check.Pass},
			wantActual: [2]string{"absent", "none"},
		},
		"permissive domains fail": {
			reader:     fakePolicyReader{domains: []string{"a", "b"}},
			want:       [2]check.Status{check.Pass, check.Fail},
			wantActual: [2]string{"absent", "a,b"},
		},
		"both absent tools skip": {
			reader:     fakePolicyReader{modulesErr: host.ErrAbsent, domainsErr: host.ErrAbsent},
			want:       [2]check.Status{check.Skip, check.Skip},
			wantReason: [2]string{"absent", "absent"},
		},
		"mixed: modules ok, domains denied": {
			reader:     fakePolicyReader{modules: []string{"base"}, domainsErr: host.ErrDenied},
			want:       [2]check.Status{check.Pass, check.Skip},
			wantActual: [2]string{"absent", ""},
			wantReason: [2]string{"", "permission-denied"},
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			findings := PolicyFindings(context.Background(), tc.reader)
			if len(findings) != 2 {
				t.Fatalf("findings = %+v, want 2", findings)
			}
			wantKeys := [2]string{"policy.unconfined", "policy.permissive_domains"}
			wantExpect := [2]string{"absent", "none"}
			for i := range findings {
				f := findings[i]
				if f.Key != wantKeys[i] || f.Family != Family || f.Expect != wantExpect[i] {
					t.Errorf("[%d] = %+v, want key %q family %q expect %q", i, f, wantKeys[i], Family, wantExpect[i])
				}
				if f.Status != tc.want[i] {
					t.Errorf("%s status = %q, want %q", f.Key, f.Status, tc.want[i])
				}
				if tc.wantSev[i] != "" && f.Severity != tc.wantSev[i] {
					t.Errorf("%s severity = %q, want %q", f.Key, f.Severity, tc.wantSev[i])
				}
				if f.Actual != tc.wantActual[i] {
					t.Errorf("%s actual = %q, want %q", f.Key, f.Actual, tc.wantActual[i])
				}
				if f.Reason != tc.wantReason[i] {
					t.Errorf("%s reason = %q, want %q", f.Key, f.Reason, tc.wantReason[i])
				}
			}
		})
	}
}

func TestPolicyNilReader(t *testing.T) {
	if got := PolicyFindings(context.Background(), nil); got != nil {
		t.Fatalf("PolicyFindings(nil) = %+v, want nil", got)
	}
}
