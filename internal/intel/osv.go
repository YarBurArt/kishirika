package intel

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/YarBurArt/kishirika/internal/check"
)

const (
	// OSV paginates ~2000 records at a time; old base kernels return
	// >10k affected CVEs (7 pages observed). 25 pages is a generous cap.
	maxOSVPages  = 25
	osvBodyLimit = 32 << 20
)

type osvQuery struct {
	Version   string     `json:"version"`
	Package   osvPackage `json:"package"`
	PageToken string     `json:"page_token,omitempty"`
}
type osvPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}
type osvResponse struct {
	Vulns []osvVuln `json:"vulns"`
	Next  string    `json:"next_page_token"`
}
type osvVuln struct {
	ID         string   `json:"id"`
	Aliases    []string `json:"aliases"`
	Summary    string   `json:"summary"`
	Published  string   `json:"published"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	Severity []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
}

// SearchOSV returns the CVEs OSV says affect version, deduplicated across IDs
// and aliases. OSV evaluates kernel CNA branch ranges server-side, so it
// decides affectedness; NVD CPE ranges over-match. Lookup fills in missing
// severity and CVSS from NVD.
func (c *Client) SearchOSV(ctx context.Context, version string) ([]CVE, error) {
	c.ensure()
	if c.OSVFunc != nil {
		return c.OSVFunc(ctx, version)
	}
	seen := make(map[string]bool)
	var findings []CVE
	token := ""
	for page := 0; page < maxOSVPages; page++ {
		body, err := json.Marshal(osvQuery{
			Version:   version,
			Package:   osvPackage{Name: "Kernel", Ecosystem: "Linux"},
			PageToken: token,
		})
		if err != nil {
			return nil, err
		}
		raw, err := c.post(ctx, &Gate{}, c.BaseOSV, body, nil, []int{429, 503}, osvBodyLimit)
		if err != nil {
			return findings, fmt.Errorf("OSV query: %w", err)
		}
		var resp osvResponse
		if err := json.Unmarshal(raw, &resp); err != nil {
			return findings, fmt.Errorf("parse OSV response: %w", err)
		}
		for _, vuln := range resp.Vulns {
			for _, id := range osvCVEIDs(vuln) {
				if seen[id] {
					continue
				}
				seen[id] = true
				findings = append(findings, osvToCVE(id, vuln))
			}
		}
		// OSV sometimes returns an empty page with a next token; only an
		// absent token ends pagination.
		token = resp.Next
		if token == "" {
			break
		}
	}
	return findings, nil
}

func osvCVEIDs(vuln osvVuln) []string {
	candidates := append([]string{vuln.ID}, vuln.Aliases...)
	var out []string
	seen := make(map[string]bool)
	for _, cand := range candidates {
		up := strings.ToUpper(strings.TrimSpace(cand))
		if strings.HasPrefix(up, "CVE-") && !seen[up] {
			seen[up] = true
			out = append(out, up)
		}
	}
	if len(out) == 0 && vuln.ID != "" {
		out = append(out, vuln.ID)
	}
	return out
}

func osvToCVE(id string, vuln osvVuln) CVE {
	cve := CVE{
		ID:          id,
		Description: vuln.Summary,
		Severity:    osvSeverity(vuln.DatabaseSpecific.Severity),
	}
	// OSV Linux records carry a CVSS vector when the CNA scored the CVE.
	// The base score gives filtering and ordering a number.
	for _, sev := range vuln.Severity {
		if score := cvssBaseScore(sev.Score); score > 0 {
			cve.CVSS = &score
			cve.Vector = sev.Score
			cve.Severity = check.SeverityFromScore(score)
			break
		}
	}
	if at, err := time.Parse(time.RFC3339, vuln.Published); err == nil {
		cve.Published = at
	}
	for _, ref := range vuln.References {
		if ref.URL != "" {
			cve.References = append(cve.References, ref.URL)
		}
	}
	return cve
}

func osvSeverity(s string) check.Severity {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "MODERATE":
		return check.Medium
	case "NEGLIGIBLE":
		return check.Info
	case "UNKNOWN", "":
		return ""
	default:
		if sev, ok := check.ParseSeverity(s); ok {
			return sev
		}
		return ""
	}
}
