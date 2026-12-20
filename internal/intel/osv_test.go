package intel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/YarBurArt/kishirika/internal/check"
)

func TestSearchOSVPaginationAndDedupe(t *testing.T) {
	var bodies []osvQuery
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q osvQuery
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil {
			t.Errorf("decode query: %v", err)
		}
		bodies = append(bodies, q)
		if q.Version != "7.3.6" || q.Package.Name != "Kernel" || q.Package.Ecosystem != "Linux" {
			t.Errorf("query = %+v", q)
		}
		switch q.PageToken {
		case "":
			_, _ = w.Write([]byte(`{"vulns":[{"id":"CVE-2024-0001","aliases":["GHSA-xxxx"],"summary":"first flaw","published":"2024-01-02T03:04:05Z","references":[{"url":"https://example.com/a"}],"database_specific":{"severity":"MODERATE"}}],"next_page_token":"p2"}`))
		case "p2":
			_, _ = w.Write([]byte(`{"vulns":[{"id":"CVE-2024-0001","summary":"dup"},{"id":"GHSA-yyyy","aliases":["CVE-2024-0002"],"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"}]}]}`))
		default:
			t.Errorf("unexpected token %q", q.PageToken)
		}
	}))
	defer srv.Close()

	c := &Client{HTTP: srv.Client(), BaseOSV: srv.URL}
	cves, err := c.SearchOSV(context.Background(), "7.3.6")
	if err != nil {
		t.Fatal(err)
	}
	if len(bodies) != 2 {
		t.Fatalf("requests = %d, want 2 pages", len(bodies))
	}
	if len(cves) != 2 {
		t.Fatalf("cves = %+v, want 2 deduplicated", cves)
	}
	if cves[0].ID != "CVE-2024-0001" || cves[0].Severity != check.Medium || cves[0].Description != "first flaw" {
		t.Errorf("first = %+v", cves[0])
	}
	if cves[1].ID != "CVE-2024-0002" {
		t.Errorf("second = %+v, want alias-resolved CVE-2024-0002", cves[1])
	}
	if cves[1].CVSS == nil || *cves[1].CVSS != 7.8 || cves[1].Severity != check.High {
		t.Errorf("second CVSS/severity = %v/%q, want 7.8/%q from vector", cves[1].CVSS, cves[1].Severity, check.High)
	}
}

func TestLookupOSVAuthoritativeOverNVD(t *testing.T) {
	srv := fakeKEVServer(t, http.StatusOK, `{"vulnerabilities":[]}`)
	search := func(context.Context, string) ([]CVE, bool, error) {
		return []CVE{
			// Start-only CPE range: RangesMatch says yes, OSV says no.
			{ID: "CVE-2021-20194", Severity: check.High, CVSS: f64(7.8), RangesMatch: true},
			{ID: "CVE-2024-0001", Severity: check.High, CVSS: f64(7.5), RangesMatch: true},
		}, false, nil
	}
	c := &Client{
		HTTP: srv.Client(), BaseKEV: srv.URL,
		OSVFunc: func(context.Context, string) ([]CVE, error) {
			return []CVE{
				{ID: "CVE-2024-0001"},
				{ID: "CVE-2024-7777", Severity: check.Medium, Description: "osv only"},
			}, nil
		},
	}
	res, err := c.Lookup(context.Background(), "7.3.6", search)
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, len(res.CVEs))
	for _, cve := range res.CVEs {
		ids = append(ids, cve.ID)
	}
	// CVE-2024-0001 enriched from the NVD pool (High 7.5 sorts first),
	// CVE-2024-7777 kept from OSV metadata, bogus 2021 entry dropped.
	if len(ids) != 2 || ids[0] != "CVE-2024-0001" || ids[1] != "CVE-2024-7777" {
		t.Fatalf("ids = %v", ids)
	}
	if res.CVEs[0].CVSS == nil || *res.CVEs[0].CVSS != 7.5 {
		t.Errorf("enriched CVSS = %v, want pool value 7.5", res.CVEs[0].CVSS)
	}
	if res.CVEs[1].Description != "osv only" {
		t.Errorf("osv-only CVE = %+v", res.CVEs[1])
	}
}
