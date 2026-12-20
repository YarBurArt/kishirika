package intel

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"time"
)

type kevRaw struct {
	CVEID              string `json:"cveID"`
	VendorProject      string `json:"vendorProject"`
	Product            string `json:"product"`
	VulnerabilityName  string `json:"vulnerabilityName"`
	DateAdded          string `json:"dateAdded"`
	DueDate            string `json:"dueDate"`
	ShortDescription   string `json:"shortDescription"`
	RansomwareCampaign string `json:"knownRansomwareCampaignUse"`
}

func parseKEVDate(s string) time.Time {
	for _, layout := range []string{"2006-01-02", time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

// KEV fetches the CISA catalog and returns only kernel-related entries,
// keyed by upper-cased CVE ID, plus the count of kernel entries.
func (c *Client) KEV(ctx context.Context) (map[string]KEVEntry, int, error) {
	c.ensure()
	body, err := c.get(ctx, &Gate{}, c.BaseKEV, nil, []int{429, 503})
	if err != nil {
		return nil, 0, err
	}
	var raws []kevRaw
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		if err := json.Unmarshal(body, &raws); err != nil {
			return nil, 0, err
		}
	} else {
		var wrapped struct {
			Vulnerabilities []kevRaw `json:"vulnerabilities"`
		}
		if err := json.Unmarshal(body, &wrapped); err != nil {
			return nil, 0, err
		}
		raws = wrapped.Vulnerabilities
	}
	out := make(map[string]KEVEntry)
	count := 0
	for _, r := range raws {
		if !strings.Contains(strings.ToLower(r.Product), "kernel") &&
			!strings.Contains(strings.ToLower(r.VendorProject), "linux") {
			continue
		}
		count++
		out[strings.ToUpper(r.CVEID)] = KEVEntry{
			CVEID:       r.CVEID,
			Vendor:      r.VendorProject,
			Product:     r.Product,
			Name:        r.VulnerabilityName,
			Description: r.ShortDescription,
			DateAdded:   parseKEVDate(r.DateAdded),
			DueDate:     parseKEVDate(r.DueDate),
			Ransomware:  r.RansomwareCampaign == "Known",
		}
	}
	return out, count, nil
}
