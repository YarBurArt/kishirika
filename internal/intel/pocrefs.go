package intel

import (
	"net/url"
	"strings"
)

// ReferencePoCs turns public exploit references into PoC candidates. NVD tags
// them in ExploitRefs; OSV references have no tag. A GitHub URL only counts
// when the repo name carries the CVE id. CVEProject/cvelistV5 is a CVE record,
// and the runner only takes repos, tree URLs and raw .c files.
func (c CVE) ReferencePoCs() []PoC {
	var out []PoC
	seen := make(map[string]bool)
	add := func(raw string) {
		candidate, ok := PoCFromURL(c.ID, raw)
		if !ok || seen[candidate.URL] {
			return
		}
		seen[candidate.URL] = true
		out = append(out, candidate)
	}
	for _, ref := range c.ExploitRefs {
		add(ref)
	}
	for _, ref := range c.References {
		// PoCFromURL only accepts GitHub repos and raw .c files, so
		// advisory/commit links fall through harmlessly.
		add(ref)
	}
	return out
}

func PoCFromURL(cveID, raw string) (PoC, bool) {
	// A repo URL without the CVE id is dropped, which also filters out
	// links to torvalds/linux.
	if !strings.Contains(strings.ToUpper(raw), strings.ToUpper(cveID)) {
		return PoC{}, false
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" {
		return PoC{}, false
	}
	if strings.HasSuffix(strings.ToLower(parsed.Path), ".c") {
		return PoC{CVEID: cveID, Repo: parsed.Path[strings.LastIndex(parsed.Path, "/")+1:], URL: raw, Source: "nvd-ref"}, true
	}
	if !isGitHubHost(parsed.Host) {
		return PoC{}, false
	}
	parts := strings.Split(strings.Trim(parsed.Path, "/"), "/")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return PoC{}, false
	}
	repo := strings.TrimSuffix(parts[1], ".git")
	if !strings.Contains(strings.ToUpper(repo), strings.ToUpper(cveID)) {
		return PoC{}, false
	}
	return PoC{CVEID: cveID, Repo: parts[0] + "/" + repo, URL: "https://github.com/" + parts[0] + "/" + repo, Source: "nvd-ref"}, true
}

func isGitHubHost(host string) bool {
	return strings.EqualFold(host, "github.com")
}
