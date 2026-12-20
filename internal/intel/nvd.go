package intel

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/YarBurArt/kishirika/internal/check"
)

// SearchNVD returns the CPE-name candidates, a truncation flag and an error.
// RangesMatch marks CPE ranges that match version, which the NVD-only fallback
// uses. OSV decides affectedness when it is available. A later-page failure
// still returns the findings collected so far.
func (c *Client) SearchNVD(ctx context.Context, version string) ([]CVE, bool, error) {
	c.ensure()
	headers := map[string]string{}
	if c.NVDKey != "" {
		headers["apiKey"] = c.NVDKey
	}

	var findings []CVE
	seen := make(map[string]bool)
	startIndex := 0
	truncated := false
	for page := 0; ; page++ {
		// cpeName is the query shape NVD answers reliably; virtualMatchString
		// with isVulnerable returns 404. cveMatchesVersion narrows the broad
		// result by checking each CPE range against the kernel.
		url := fmt.Sprintf("%s?cpeName=cpe:2.3:o:linux:linux_kernel:%s:*&startIndex=%d&resultsPerPage=%d", c.BaseNVD, version, startIndex, c.PageSize)
		body, err := c.get(ctx, c.NVDGate, url, headers, []int{429})
		if err != nil {
			return findings, truncated, err
		}
		var resp nvdResponse
		if err := json.Unmarshal(body, &resp); err != nil {
			return findings, truncated, fmt.Errorf("parse NVD response: %w", err)
		}
		startIndex += len(resp.Vulnerabilities)
		for _, vuln := range resp.Vulnerabilities {
			raw := vuln.CVE
			if seen[raw.ID] || raw.ID == "" {
				continue
			}
			seen[raw.ID] = true
			cve := toCVE(raw)
			cve.RangesMatch = cveMatchesVersion(raw, version)
			findings = append(findings, cve)
		}
		if len(resp.Vulnerabilities) == 0 || startIndex >= resp.TotalResults {
			break
		}
		if page+1 >= c.MaxNVDPages {
			truncated = true
			break
		}
	}
	return findings, truncated, nil
}

type nvdResponse struct {
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE nvdCVE `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdCVE struct {
	ID           string `json:"id"`
	Published    string `json:"published"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics    nvdMetrics `json:"metrics"`
	References []struct {
		URL  string   `json:"url"`
		Tags []string `json:"tags"`
	} `json:"references"`
	Configurations []struct {
		Nodes []nvdNode `json:"nodes"`
	} `json:"configurations"`
}

type nvdMetrics struct {
	V40 []nvdMetric `json:"cvssMetricV40"`
	V31 []nvdMetric `json:"cvssMetricV31"`
	V30 []nvdMetric `json:"cvssMetricV30"`
	V2  []nvdMetric `json:"cvssMetricV2"`
}

type nvdMetric struct {
	CVSSData nvdCVSSData `json:"cvssData"`
}

type nvdCVSSData struct {
	BaseScore    *float64 `json:"baseScore"`
	BaseSeverity string   `json:"baseSeverity"`
	VectorString string   `json:"vectorString"`
}

type nvdNode struct {
	Operator string        `json:"operator"`
	Negate   bool          `json:"negate"`
	CPEMatch []nvdCPEMatch `json:"cpeMatch"`
	Children []nvdNode     `json:"children"`
}

type nvdCPEMatch struct {
	Vulnerable            bool   `json:"vulnerable"`
	Criteria              string `json:"criteria"`
	VersionStartIncluding string `json:"versionStartIncluding"`
	VersionStartExcluding string `json:"versionStartExcluding"`
	VersionEndIncluding   string `json:"versionEndIncluding"`
	VersionEndExcluding   string `json:"versionEndExcluding"`
}

func toCVE(raw nvdCVE) CVE {
	cve := CVE{
		ID:          raw.ID,
		Description: nvdDescription(raw),
		Published:   nvdPublished(raw),
	}
	cve.Severity, cve.CVSS, cve.Vector = nvdCVSS(raw)
	for _, ref := range raw.References {
		if ref.URL != "" {
			cve.References = append(cve.References, ref.URL)
			for _, tag := range ref.Tags {
				if strings.EqualFold(tag, "exploit") {
					cve.ExploitRefs = append(cve.ExploitRefs, ref.URL)
				}
			}
		}
	}
	return cve
}

func nvdDescription(raw nvdCVE) string {
	desc := ""
	for _, d := range raw.Descriptions {
		if desc == "" {
			desc = d.Value
		}
		if d.Lang == "en" {
			return d.Value
		}
	}
	return desc
}

func nvdPublished(raw nvdCVE) time.Time {
	// NVD's feed omits the timezone on published dates, so RFC3339 alone
	// would drop every publication date.
	for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05.999999999", "2006-01-02T15:04:05"} {
		if t, err := time.Parse(layout, raw.Published); err == nil {
			return t
		}
	}
	return time.Time{}
}

func nvdCVSS(raw nvdCVE) (check.Severity, *float64, string) {
	groups := [][]nvdMetric{raw.Metrics.V40, raw.Metrics.V31, raw.Metrics.V30, raw.Metrics.V2}
	for _, group := range groups {
		for _, m := range group {
			if m.CVSSData.BaseScore == nil {
				continue
			}
			score := *m.CVSSData.BaseScore
			severity, ok := check.ParseSeverity(m.CVSSData.BaseSeverity)
			if !ok {
				severity = check.SeverityFromScore(score)
			}
			return severity, &score, m.CVSSData.VectorString
		}
	}
	return check.Info, nil, ""
}

func cveMatchesVersion(raw nvdCVE, version string) bool {
	for _, cfg := range raw.Configurations {
		for _, node := range flattenNodes(cfg.Nodes, nil) {
			if nodeMatches(node, version) {
				return true
			}
		}
	}
	return false
}

func flattenNodes(nodes []nvdNode, out []nvdNode) []nvdNode {
	for _, n := range nodes {
		out = append(out, n)
		out = flattenNodes(n.Children, out)
	}
	return out
}

func nodeMatches(node nvdNode, version string) bool {
	var matches []nvdCPEMatch
	for _, m := range node.CPEMatch {
		if m.Vulnerable && isKernelCriteria(m.Criteria) {
			matches = append(matches, m)
		}
	}
	if len(matches) == 0 {
		return false
	}
	matched := false
	if strings.EqualFold(node.Operator, "AND") {
		matched = true
		for _, m := range matches {
			if !cpeMatchMatches(m, version) {
				matched = false
				break
			}
		}
	} else {
		for _, m := range matches {
			if cpeMatchMatches(m, version) {
				matched = true
				break
			}
		}
	}
	if node.Negate {
		return !matched
	}
	return matched
}

func isKernelCriteria(criteria string) bool {
	parts := strings.Split(criteria, ":")
	return len(parts) > 4 &&
		strings.EqualFold(parts[3], "linux") &&
		strings.EqualFold(parts[4], "linux_kernel")
}

func cpeMatchMatches(m nvdCPEMatch, version string) bool {
	if m.VersionStartIncluding != "" || m.VersionStartExcluding != "" ||
		m.VersionEndIncluding != "" || m.VersionEndExcluding != "" {
		return inRange(version, m.VersionStartIncluding, m.VersionStartExcluding,
			m.VersionEndIncluding, m.VersionEndExcluding)
	}
	parts := strings.Split(m.Criteria, ":")
	critVersion := "*"
	if len(parts) > 5 {
		critVersion = parts[5]
	}
	// "6.8:rc1" is not the released 6.8; without this check every rc
	// CPE would flag the matching stable kernel as affected.
	if len(parts) > 6 && parts[6] != "*" && parts[6] != "0" {
		return false
	}
	if critVersion == "*" {
		// A bare * with no range means "any version" in CPE, but older NVD
		// kernel entries use it for "unknown" (CVE-1999-0656, for example).
		// Matching it would flag every kernel, so Lookup's OSV intersection
		// does the range check for those.
		return false
	}
	return CompareVersion(version, critVersion) == 0
}
