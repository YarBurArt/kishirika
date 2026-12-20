package intel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/YarBurArt/kishirika/internal/check"
)

func kernelCriteria(version string) string {
	return "cpe:2.3:o:linux:linux_kernel:" + version + ":*:*:*:*:*:*:*"
}

func cpeMatch(criteria string, vulnerable bool, versionRange map[string]any) map[string]any {
	m := map[string]any{"vulnerable": vulnerable, "criteria": criteria}
	for k, v := range versionRange {
		m[k] = v
	}
	return m
}

func exactMatch(version string) map[string]any {
	return cpeMatch(kernelCriteria(version), true, nil)
}

func rangeMatch(fields map[string]any) map[string]any {
	return cpeMatch(kernelCriteria("*"), true, fields)
}

func node(operator string, negate bool, matches, children []any) map[string]any {
	return map[string]any{
		"operator": operator,
		"negate":   negate,
		"cpeMatch": matches,
		"children": children,
	}
}

func cveEntry(id string, nodes []any) map[string]any {
	return map[string]any{
		"id":        id,
		"published": "2024-01-02T03:04:05.827",
		"descriptions": []any{
			map[string]any{"lang": "en", "value": id + " description"},
		},
		"references": []any{
			map[string]any{"url": "https://example.com/" + id},
			map[string]any{"url": ""},
		},
		"configurations": []any{
			map[string]any{"nodes": nodes},
		},
	}
}

func marshalPage(t *testing.T, total int, cves []any) []byte {
	t.Helper()
	vulns := make([]any, 0, len(cves))
	for _, c := range cves {
		vulns = append(vulns, map[string]any{"cve": c})
	}
	body, err := json.Marshal(map[string]any{"totalResults": total, "vulnerabilities": vulns})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func testClient(srv *httptest.Server) *Client {
	return &Client{
		HTTP:       srv.Client(),
		BaseNVD:    srv.URL,
		NVDGate:    NewGate(0),
		GitHubGate: NewGate(0),
		PageSize:   100,
	}
}

func cveIDs(cves []CVE) []string {
	ids := make([]string, 0, len(cves))
	for _, c := range cves {
		ids = append(ids, c.ID)
	}
	return ids
}

func TestSearchNVD(t *testing.T) {
	// (a) exact-version match, (h) CVSS v31 extraction + severity.
	exact := cveEntry("CVE-2024-0001", []any{
		node("OR", false, []any{exactMatch("6.8.0")}, nil),
	})
	exact["descriptions"] = []any{
		map[string]any{"lang": "es", "value": "other language description"},
		map[string]any{"lang": "en", "value": "english description"},
	}
	exact["metrics"] = map[string]any{
		"cvssMetricV31": []any{
			map[string]any{"cvssData": map[string]any{
				"baseScore": 7.5, "baseSeverity": "HIGH", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
			}},
		},
	}

	// (b) range match (startExcluding 6.7.0, endIncluding 6.8.0), nested in a child node.
	ranged := cveEntry("CVE-2024-0002", []any{
		node("OR", false, nil, []any{
			node("OR", false, []any{rangeMatch(map[string]any{
				"versionStartExcluding": "6.7.0",
				"versionEndIncluding":   "6.8.0",
			})}, nil),
		}),
	})
	ranged["metrics"] = map[string]any{
		"cvssMetricV2": []any{
			map[string]any{"cvssData": map[string]any{
				"baseScore": 5.0, "vectorString": "AV:N/AC:L/Au:N/C:N/I:P/A:N",
			}},
		},
	}

	fixture := []any{
		exact,
		ranged,
		// (c) endExcluding 6.8.0 does not match 6.8.0.
		cveEntry("CVE-2024-0003", []any{
			node("OR", false, []any{rangeMatch(map[string]any{"versionEndExcluding": "6.8.0"})}, nil),
		}),
		// (d) non-kernel CPE.
		cveEntry("CVE-2024-0004", []any{
			node("OR", false, []any{
				cpeMatch("cpe:2.3:o:microsoft:windows:6.8.0:*:*:*:*:*:*:*", true, nil),
			}, nil),
		}),
		// (e) vulnerable: false.
		cveEntry("CVE-2024-0005", []any{
			node("OR", false, []any{cpeMatch(kernelCriteria("6.8.0"), false, nil)}, nil),
		}),
		// (f) AND node where every kernel match applies.
		cveEntry("CVE-2024-0006", []any{
			node("AND", false, []any{
				exactMatch("6.8.0"),
				rangeMatch(map[string]any{"versionStartIncluding": "6.8.0", "versionEndExcluding": "6.9.0"}),
			}, nil),
		}),
		// (g) negated node: matching version inverted to no-match.
		cveEntry("CVE-2024-0007", []any{
			node("OR", true, []any{exactMatch("6.8.0")}, nil),
		}),
		// AND node where one match fails.
		cveEntry("CVE-2024-0008", []any{
			node("AND", false, []any{exactMatch("6.8.0"), exactMatch("6.7.0")}, nil),
		}),
		// Bare "*" with no range never matches on its own (see nvd.go).
		cveEntry("CVE-2024-0009", []any{
			node("OR", false, []any{exactMatch("*")}, nil),
		}),
		exact, // duplicate ID must be deduped
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(marshalPage(t, len(fixture), fixture))
	}))
	defer srv.Close()

	cves, truncated, err := testClient(srv).SearchNVD(context.Background(), "6.8.0")
	if err != nil {
		t.Fatal(err)
	}
	if truncated {
		t.Error("truncated = true, want false")
	}
	// The pool holds every candidate; RangesMatch marks version matches.
	want := []string{"CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003", "CVE-2024-0004", "CVE-2024-0005", "CVE-2024-0006", "CVE-2024-0007", "CVE-2024-0008", "CVE-2024-0009"}
	if got := cveIDs(cves); !slices.Equal(got, want) {
		t.Fatalf("IDs = %v, want %v", got, want)
	}
	wantMatch := []bool{true, true, false, false, false, true, false, false, false}
	for i, cve := range cves {
		if cve.RangesMatch != wantMatch[i] {
			t.Errorf("%s RangesMatch = %v, want %v", cve.ID, cve.RangesMatch, wantMatch[i])
		}
	}

	first := cves[0]
	if first.Description != "english description" {
		t.Errorf("Description = %q, want english description", first.Description)
	}
	if first.CVSS == nil || *first.CVSS != 7.5 {
		t.Errorf("CVSS = %v, want 7.5", first.CVSS)
	}
	if first.Severity != check.High {
		t.Errorf("Severity = %q, want %q", first.Severity, check.High)
	}
	if first.Vector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" {
		t.Errorf("Vector = %q", first.Vector)
	}
	if first.Published.Year() != 2024 || first.Published.Month() != 1 || first.Published.Day() != 2 {
		t.Errorf("Published = %v, want 2024-01-02", first.Published)
	}
	if !slices.Equal(first.References, []string{"https://example.com/CVE-2024-0001"}) {
		t.Errorf("References = %v, want only the non-empty URL", first.References)
	}
	// CVE-2024-0002 has no baseSeverity: severity falls back to the score.
	if cves[1].CVSS == nil || *cves[1].CVSS != 5.0 || cves[1].Severity != check.Medium {
		t.Errorf("CVE-2024-0002 CVSS/severity = %v/%q, want 5.0/%q", cves[1].CVSS, cves[1].Severity, check.Medium)
	}
}

func simpleCVE(id string) map[string]any {
	return cveEntry(id, []any{node("OR", false, []any{exactMatch("6.8.0")}, nil)})
}

func TestSearchNVDPagination(t *testing.T) {
	pages := map[int][]any{
		0: {simpleCVE("CVE-2024-1001"), simpleCVE("CVE-2024-1002")},
		2: {simpleCVE("CVE-2024-1003")},
	}
	var mu sync.Mutex
	var starts []int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start, err := strconv.Atoi(r.URL.Query().Get("startIndex"))
		if err != nil {
			t.Errorf("bad startIndex: %v", err)
		}
		mu.Lock()
		starts = append(starts, start)
		mu.Unlock()
		_, _ = w.Write(marshalPage(t, 3, pages[start]))
	}))
	defer srv.Close()

	client := testClient(srv)
	client.PageSize = 2
	cves, truncated, err := client.SearchNVD(context.Background(), "6.8.0")
	if err != nil {
		t.Fatal(err)
	}
	if truncated {
		t.Error("truncated = true, want false")
	}
	want := []string{"CVE-2024-1001", "CVE-2024-1002", "CVE-2024-1003"}
	if got := cveIDs(cves); !slices.Equal(got, want) {
		t.Fatalf("IDs = %v, want %v", got, want)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(starts, []int{0, 2}) {
		t.Errorf("startIndex values = %v, want [0 2]", starts)
	}
}

func TestSearchNVDTruncated(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start, _ := strconv.Atoi(r.URL.Query().Get("startIndex"))
		_, _ = w.Write(marshalPage(t, 2, []any{simpleCVE("CVE-2024-200" + strconv.Itoa(start))}))
	}))
	defer srv.Close()

	client := testClient(srv)
	client.PageSize = 1
	client.MaxNVDPages = 1
	cves, truncated, err := client.SearchNVD(context.Background(), "6.8.0")
	if err != nil {
		t.Fatal(err)
	}
	if !truncated {
		t.Error("truncated = false, want true")
	}
	if len(cves) != 1 {
		t.Errorf("got %d CVEs, want 1 from the single allowed page", len(cves))
	}
}

func TestSearchNVD429Retry(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if requests.Add(1) == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write(marshalPage(t, 1, []any{simpleCVE("CVE-2024-3001")}))
	}))
	defer srv.Close()

	client := testClient(srv)
	var sleepCount atomic.Int32
	client.NVDGate = &Gate{
		Sleep: func(context.Context, time.Duration) error {
			sleepCount.Add(1)
			return nil
		},
	}
	cves, truncated, err := client.SearchNVD(context.Background(), "6.8.0")
	if err != nil {
		t.Fatal(err)
	}
	if truncated {
		t.Error("truncated = true, want false")
	}
	if got := cveIDs(cves); !slices.Equal(got, []string{"CVE-2024-3001"}) {
		t.Fatalf("IDs = %v, want [CVE-2024-3001]", got)
	}
	if n := requests.Load(); n != 2 {
		t.Errorf("requests = %d, want 2 (429 then 200)", n)
	}
	if sleepCount.Load() == 0 {
		t.Error("gate Sleep was never called for the 429 retry")
	}
}

func TestReleaseCandidateCPEDoesNotMatchStable(t *testing.T) {
	rc := nvdCPEMatch{
		Criteria: "cpe:2.3:o:linux:linux_kernel:6.8:rc1:*:*:*:*:*:*",
	}
	if cpeMatchMatches(rc, "6.8.0") {
		t.Fatal("6.8 rc1 must not match the 6.8.0 release")
	}
	if !cpeMatchMatches(nvdCPEMatch{Criteria: kernelCriteria("6.8.0"), Vulnerable: true}, "6.8.0") {
		t.Fatal("exact stable CPE must still match")
	}
}
