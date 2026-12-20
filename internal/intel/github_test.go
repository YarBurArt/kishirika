package intel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPoCsFilterDedupeAndToken(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if q := r.URL.Query().Get("q"); q != "CVE-2024-0001" {
			t.Errorf("q = %q, want CVE-2024-0001", q)
		}
		_, _ = w.Write([]byte(`{"items":[
			{"name":"exploit-cve-2024-0001","full_name":"a/exploit","html_url":"https://github.com/a/CVE-2024-0001-exploit","description":"poc","stargazers_count":42,"language":"Python"},
			{"name":"dup","full_name":"b/dup","html_url":"https://github.com/a/CVE-2024-0001-exploit","description":"CVE-2024-0001 dup","stargazers_count":1,"language":"C"},
			{"name":"x","full_name":"c/x","html_url":"https://github.com/c/CVE-2024-0001-go","description":"CVE-2024-0001 in go","stargazers_count":9,"language":"Go"},
			{"name":"y","full_name":"d/y","html_url":"https://github.com/d/unrelated","description":"CVE-2024-0001 in description only","stargazers_count":9,"language":"C"},
			{"name":"CVE-2024-0001-c","full_name":"e/e","html_url":"https://github.com/e/cve-2024-0001-c","description":"","stargazers_count":7,"language":"c"}
		]}`))
	}))
	defer srv.Close()

	c := &Client{HTTP: srv.Client(), BaseGitHub: srv.URL, GitHubToken: "tok123"}
	got, err := c.PoCs(context.Background(), "CVE-2024-0001")
	if err != nil {
		t.Fatal(err)
	}
	if gotAuth != "Bearer tok123" {
		t.Fatalf("Authorization = %q, want Bearer tok123", gotAuth)
	}
	if len(got) != 2 {
		t.Fatalf("len = %d, want 2: %+v", len(got), got)
	}
	if got[0].Repo != "a/exploit" || got[0].URL != "https://github.com/a/CVE-2024-0001-exploit" || got[0].Stars != 42 || got[0].Language != "Python" || got[0].CVEID != "CVE-2024-0001" {
		t.Errorf("first poc wrong: %+v", got[0])
	}
	if got[1].Repo != "e/e" || got[1].Stars != 7 {
		t.Errorf("second poc wrong: %+v", got[1])
	}
}
