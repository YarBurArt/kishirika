package intel

import "testing"

func TestReferencePoCs(t *testing.T) {
	cve := CVE{
		ID:          "CVE-2024-1086",
		ExploitRefs: []string{"https://github.com/Notselwyn/CVE-2024-1086"},
		References: []string{
			"https://github.com/Notselwyn/CVE-2024-1086",
			"https://github.com/torvalds/linux/commit/abc",
			"https://github.com/CVEProject/cvelistV5/blob/main/cves/2024/1xxx/CVE-2024-1086.json",
			"https://example.com/CVE-2024-1086.c",
			"http://insecure.example.com/CVE-2024-1086",
		},
	}
	pocs := cve.ReferencePoCs()
	if len(pocs) != 2 {
		t.Fatalf("pocs = %+v, want github repo + CVE-named .c file, deduped", pocs)
	}
	if pocs[0].Repo != "Notselwyn/CVE-2024-1086" || pocs[0].Source != "nvd-ref" {
		t.Errorf("first = %+v", pocs[0])
	}
	if pocs[1].URL != "https://example.com/CVE-2024-1086.c" {
		t.Errorf("second = %+v", pocs[1])
	}
}
