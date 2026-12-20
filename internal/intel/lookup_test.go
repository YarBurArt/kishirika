package intel

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/YarBurArt/kishirika/internal/check"
)

func f64(v float64) *float64 { return &v }

const fakeKEVJSON = `{"vulnerabilities":[
	{"cveID":"CVE-2024-0001","vendorProject":"Linux","product":"Linux Kernel","knownRansomwareCampaignUse":"Known"},
	{"cveID":"CVE-2024-9999","vendorProject":"Linux","product":"Linux Kernel","knownRansomwareCampaignUse":"Unknown"}
]}`

func fakeKEVServer(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestLookupMergeAndSort(t *testing.T) {
	srv := fakeKEVServer(t, http.StatusOK, fakeKEVJSON)
	search := func(ctx context.Context, version string) ([]CVE, bool, error) {
		if version != "6.8.0" {
			t.Errorf("version = %q", version)
		}
		return []CVE{
			{ID: "CVE-2024-0001", Severity: check.High, CVSS: f64(7.5)},
			{ID: "CVE-2024-0002", Severity: check.Critical, CVSS: f64(9.0)},
			{ID: "CVE-2024-0003", Severity: check.High, CVSS: f64(8.0)},
		}, true, nil
	}
	c := &Client{
		HTTP: srv.Client(), BaseKEV: srv.URL,
		OSVFunc: func(context.Context, string) ([]CVE, error) {
			return []CVE{{ID: "CVE-2024-0001"}, {ID: "CVE-2024-0002"}, {ID: "CVE-2024-0003"}}, nil
		},
	}
	res, err := c.Lookup(context.Background(), "6.8.0", search)
	if err != nil {
		t.Fatal(err)
	}
	if res.Kernel != "6.8.0" || !res.Truncated {
		t.Errorf("kernel/truncated wrong: %+v", res)
	}
	if res.NVDStatus != "" || res.KEVStatus != "" {
		t.Errorf("statuses not empty: %+v", res)
	}
	if res.KEVKernel != 2 || res.KEVMatched != 1 {
		t.Errorf("KEVKernel=%d KEVMatched=%d, want 2/1", res.KEVKernel, res.KEVMatched)
	}
	// KEV-matched CVE-2024-0001 sorts first despite lower severity.
	wantOrder := []string{"CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003"}
	if len(res.CVEs) != len(wantOrder) {
		t.Fatalf("len CVEs = %d", len(res.CVEs))
	}
	for i, id := range wantOrder {
		if res.CVEs[i].ID != id {
			t.Errorf("CVEs[%d] = %s, want %s (all: %+v)", i, res.CVEs[i].ID, id, res.CVEs)
		}
	}
	matched := res.CVEs[0]
	if !matched.InKEV || !matched.Ransomware {
		t.Errorf("matched CVE not annotated: %+v", matched)
	}
	if res.CVEs[1].InKEV || res.CVEs[2].InKEV {
		t.Errorf("unmatched CVE annotated: %+v", res.CVEs)
	}
}

func TestLookupKEVOnlyFails(t *testing.T) {
	srv := fakeKEVServer(t, http.StatusInternalServerError, "")
	search := func(ctx context.Context, version string) ([]CVE, bool, error) {
		return []CVE{{ID: "CVE-2024-0001", Severity: check.High, RangesMatch: true}}, false, nil
	}
	c := &Client{
		HTTP: srv.Client(), BaseKEV: srv.URL,
		OSVFunc: func(context.Context, string) ([]CVE, error) { return nil, errors.New("osv boom") },
	}
	res, err := c.Lookup(context.Background(), "6.8.0", search)
	if err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if !strings.HasPrefix(res.KEVStatus, "error: ") {
		t.Errorf("KEVStatus = %q", res.KEVStatus)
	}
	if len(res.CVEs) != 1 || res.KEVMatched != 0 || res.KEVKernel != 0 {
		t.Errorf("res wrong: %+v", res)
	}
}

func TestLookupBothFail(t *testing.T) {
	srv := fakeKEVServer(t, http.StatusInternalServerError, "")
	search := func(ctx context.Context, version string) ([]CVE, bool, error) {
		return nil, false, errors.New("nvd boom")
	}
	c := &Client{
		HTTP: srv.Client(), BaseKEV: srv.URL,
		OSVFunc: func(context.Context, string) ([]CVE, error) { return nil, errors.New("osv boom") },
	}
	res, err := c.Lookup(context.Background(), "6.8.0", search)
	if err == nil {
		t.Fatal("err = nil, want error")
	}
	if !strings.Contains(err.Error(), "nvd boom") {
		t.Errorf("err = %v", err)
	}
	if !strings.HasPrefix(res.NVDStatus, "error: ") || !strings.HasPrefix(res.KEVStatus, "error: ") {
		t.Errorf("statuses wrong: %+v", res)
	}
	if res.CVEs != nil {
		t.Errorf("CVEs = %v, want nil", res.CVEs)
	}
}

func TestLookupNVDOnlyFails(t *testing.T) {
	srv := fakeKEVServer(t, http.StatusOK, fakeKEVJSON)
	search := func(ctx context.Context, version string) ([]CVE, bool, error) {
		return []CVE{{ID: "CVE-2024-0001"}}, false, errors.New("nvd boom")
	}
	c := &Client{
		HTTP: srv.Client(), BaseKEV: srv.URL,
		OSVFunc: func(context.Context, string) ([]CVE, error) {
			return []CVE{{ID: "CVE-2024-0001", Severity: check.High}}, nil
		},
	}
	res, err := c.Lookup(context.Background(), "6.8.0", search)
	if err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
	if !strings.HasPrefix(res.NVDStatus, "error: ") || len(res.CVEs) != 1 || res.KEVKernel != 2 || res.KEVMatched != 1 {
		t.Errorf("res wrong: %+v", res)
	}
}

func TestSelectCVEsKeepsOSVMetadata(t *testing.T) {
	osv := []CVE{{
		ID: "CVE-2024-1086", Severity: check.Critical, CVSS: f64(9.8),
		References: []string{"https://osv.example/1086"},
	}}
	pool := []CVE{{
		ID: "CVE-2024-1086", Description: "nvd description",
		References:  []string{"https://nvd.example/1086"},
		ExploitRefs: []string{"https://github.com/x/CVE-2024-1086"},
	}}
	got := selectCVEs(pool, osv, false)
	if len(got) != 1 {
		t.Fatalf("len = %d, want 1", len(got))
	}
	if got[0].Severity != check.Critical || got[0].CVSS == nil || *got[0].CVSS != 9.8 {
		t.Fatalf("OSV severity/CVSS lost: %+v", got[0])
	}
	if !slices.Contains(got[0].References, "https://osv.example/1086") ||
		!slices.Contains(got[0].References, "https://nvd.example/1086") {
		t.Fatalf("references not merged: %+v", got[0].References)
	}
	if len(got[0].ExploitRefs) != 1 {
		t.Fatalf("NVD exploit refs lost: %+v", got[0].ExploitRefs)
	}
}
