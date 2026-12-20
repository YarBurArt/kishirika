package intel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestKEVKernelFilterRansomwareDates(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"vulnerabilities":[
			{"cveID":"CVE-2024-0001","vendorProject":"Linux","product":"Linux Kernel","vulnerabilityName":"Kernel flaw","dateAdded":"2024-01-15","dueDate":"2024-02-05","shortDescription":"bad kernel bug","knownRansomwareCampaignUse":"Known"},
			{"cveID":"cve-2023-9999","vendorProject":"Foo","product":"Some kernel module","vulnerabilityName":"Other","dateAdded":"2023-06-01","dueDate":"2023-06-22","shortDescription":"x","knownRansomwareCampaignUse":"Unknown"},
			{"cveID":"CVE-2022-1111","vendorProject":"Microsoft","product":"Windows","vulnerabilityName":"Win","dateAdded":"2022-01-01","dueDate":"2022-01-22","shortDescription":"y","knownRansomwareCampaignUse":"Known"}
		]}`))
	}))
	defer srv.Close()

	c := &Client{HTTP: srv.Client(), BaseKEV: srv.URL}
	got, count, err := c.KEV(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("kernel count = %d, want 2", count)
	}
	if len(got) != 2 {
		t.Fatalf("len(map) = %d, want 2: %v", len(got), got)
	}
	e, ok := got["CVE-2024-0001"]
	if !ok {
		t.Fatalf("missing CVE-2024-0001: %v", got)
	}
	if !e.Ransomware {
		t.Error("CVE-2024-0001 Ransomware = false, want true")
	}
	if e.Vendor != "Linux" || e.Product != "Linux Kernel" || e.Name != "Kernel flaw" || e.Description != "bad kernel bug" {
		t.Errorf("entry fields wrong: %+v", e)
	}
	if !e.DateAdded.Equal(time.Date(2024, 1, 15, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("DateAdded = %v", e.DateAdded)
	}
	if !e.DueDate.Equal(time.Date(2024, 2, 5, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("DueDate = %v", e.DueDate)
	}
	// Lowercase cveID stored under upper-cased key, not ransomware.
	e2, ok := got["CVE-2023-9999"]
	if !ok {
		t.Fatalf("missing CVE-2023-9999 (upper key): %v", got)
	}
	if e2.Ransomware {
		t.Error("CVE-2023-9999 Ransomware = true, want false")
	}
}

func TestKEVBareArray(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[{"cveID":"CVE-2021-7777","vendorProject":"Linux","product":"Linux","knownRansomwareCampaignUse":"Unknown"}]`))
	}))
	defer srv.Close()

	c := &Client{HTTP: srv.Client(), BaseKEV: srv.URL}
	got, count, err := c.KEV(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 || got["CVE-2021-7777"].CVEID != "CVE-2021-7777" {
		t.Fatalf("count=%d got=%v", count, got)
	}
}
