package intel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
)

type gitHubItem struct {
	Name            string `json:"name"`
	FullName        string `json:"full_name"`
	HTMLURL         string `json:"html_url"`
	Description     string `json:"description"`
	StargazersCount int    `json:"stargazers_count"`
	Language        string `json:"language"`
}

// PoCs searches GitHub for repositories mentioning cveID, keeping only
// C/Python repos whose URL contains the CVE id (case-insensitive).
func (c *Client) PoCs(ctx context.Context, cveID string) ([]PoC, error) {
	c.ensure()
	u := fmt.Sprintf("%s?q=%s&sort=stars&order=desc&per_page=10", c.BaseGitHub, url.QueryEscape(cveID))
	var headers map[string]string
	if c.GitHubToken != "" {
		headers = map[string]string{"Authorization": "Bearer " + c.GitHubToken}
	}
	body, err := c.get(ctx, c.GitHubGate, u, headers, []int{403, 429})
	if err != nil {
		return nil, err
	}
	var resp struct {
		Items []gitHubItem `json:"items"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, err
	}
	upper := strings.ToUpper(cveID)
	seen := make(map[string]bool)
	var out []PoC
	for _, it := range resp.Items {
		lang := strings.ToLower(it.Language)
		if lang != "c" && lang != "python" {
			continue
		}
		if !strings.Contains(strings.ToUpper(it.HTMLURL), upper) {
			continue
		}
		if seen[it.HTMLURL] {
			continue
		}
		seen[it.HTMLURL] = true
		out = append(out, PoC{
			CVEID:       cveID,
			Repo:        it.FullName,
			URL:         it.HTMLURL,
			Description: it.Description,
			Stars:       it.StargazersCount,
			Language:    it.Language,
			Source:      "github",
		})
	}
	return out, nil
}
