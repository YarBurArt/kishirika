// Package intel queries OSV, NVD and CISA KEV for a kernel version and finds
// candidate PoCs on GitHub.
package intel

import (
	"context"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/YarBurArt/kishirika/internal/check"
)

// CVE is one vulnerability affecting the tested kernel version.
type CVE struct {
	ID          string         `json:"id"`
	Description string         `json:"description,omitempty"`
	Severity    check.Severity `json:"severity,omitempty"`
	CVSS        *float64       `json:"cvss,omitempty"`
	Vector      string         `json:"vector,omitempty"`
	Published   time.Time      `json:"published,omitzero"`
	References  []string       `json:"references,omitempty"`
	InKEV       bool           `json:"in_kev,omitempty"`
	Ransomware  bool           `json:"ransomware,omitempty"`
	// RangesMatch marks a CPE range hit from the NVD search. Only the
	// NVD-only fallback uses it, and it is never serialized.
	RangesMatch bool `json:"-"`
	// ExploitRefs are reference URLs NVD tags as exploits; they are PoC
	// candidates without any GitHub search.
	ExploitRefs []string `json:"exploit_refs,omitempty"`
}

// KEVEntry is one CISA Known Exploited Vulnerabilities catalog row.
type KEVEntry struct {
	CVEID       string    `json:"cve_id"`
	Vendor      string    `json:"vendor,omitempty"`
	Product     string    `json:"product,omitempty"`
	Name        string    `json:"name,omitempty"`
	Description string    `json:"description,omitempty"`
	DateAdded   time.Time `json:"date_added,omitzero"`
	DueDate     time.Time `json:"due_date,omitzero"`
	Ransomware  bool      `json:"ransomware,omitempty"`
}

// PoC is one GitHub repository that claims to exploit a CVE.
type PoC struct {
	CVEID       string `json:"cve_id"`
	Repo        string `json:"repo"`
	URL         string `json:"url"`
	Description string `json:"description,omitempty"`
	Stars       int    `json:"stars"`
	Language    string `json:"language,omitempty"`
	Source      string `json:"source,omitempty"` // "github" | "nvd-ref"
}

// Result holds the merged OSV, NVD and KEV answer for one version. Status
// fields are empty on success and "error: <cause>" on failure.
type Result struct {
	Kernel     string `json:"kernel"`
	CVEs       []CVE  `json:"cves"`
	NVDStatus  string `json:"nvd_status,omitempty"`
	OSVStatus  string `json:"osv_status,omitempty"`
	KEVStatus  string `json:"kev_status,omitempty"`
	KEVKernel  int    `json:"kev_kernel_entries"`
	KEVMatched int    `json:"kev_matched"`
	Truncated  bool   `json:"truncated,omitempty"`
}

// Client talks to OSV, NVD, KEV and GitHub. Zero values get production defaults.
type Client struct {
	HTTP       *http.Client
	BaseNVD    string
	BaseKEV    string
	BaseOSV    string
	BaseGitHub string
	// OSVFunc overrides the OSV search; tests inject fakes here.
	OSVFunc      func(ctx context.Context, version string) ([]CVE, error)
	NVDKey       string
	GitHubToken  string
	NVDGate      *Gate
	GitHubGate   *Gate
	MaxNVDPages  int
	PageSize     int
	RequestLimit int64
}

const (
	defaultNVDURL    = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	defaultKEVURL    = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	defaultGitHubURL = "https://api.github.com/search/repositories"
	defaultOSVURL    = "https://api.osv.dev/v1/query"
	userAgent        = "kishirika/0.1"
)

// NewClientFromEnv reads NVD_API_KEY, GITHUB_TOKEN or GH_TOKEN, and the
// optional NVD_MIN_INTERVAL override.
func NewClientFromEnv() *Client {
	key := os.Getenv("NVD_API_KEY")
	interval := 6 * time.Second
	if key != "" {
		interval = 600 * time.Millisecond
	}
	if raw := os.Getenv("NVD_MIN_INTERVAL"); raw != "" {
		if seconds, err := strconv.ParseFloat(raw, 64); err == nil && seconds >= 0 {
			interval = time.Duration(seconds * float64(time.Second))
		}
	}
	token := os.Getenv("GITHUB_TOKEN")
	if token == "" {
		token = os.Getenv("GH_TOKEN")
	}
	ghInterval := 6 * time.Second
	if token != "" {
		ghInterval = 2 * time.Second
	}
	return &Client{
		NVDKey:      key,
		GitHubToken: token,
		NVDGate:     NewGate(interval),
		GitHubGate:  NewGate(ghInterval),
	}
}

func (c *Client) ensure() {
	if c.HTTP == nil {
		c.HTTP = &http.Client{Timeout: 30 * time.Second}
	}
	if c.BaseNVD == "" {
		c.BaseNVD = defaultNVDURL
	}
	if c.BaseKEV == "" {
		c.BaseKEV = defaultKEVURL
	}
	if c.BaseGitHub == "" {
		c.BaseGitHub = defaultGitHubURL
	}
	if c.BaseOSV == "" {
		c.BaseOSV = defaultOSVURL
	}
	if c.MaxNVDPages <= 0 {
		c.MaxNVDPages = 8
	}
	if c.PageSize <= 0 {
		c.PageSize = 2000
	}
	if c.RequestLimit <= 0 {
		c.RequestLimit = 8 << 20
	}
	if c.NVDGate == nil {
		c.NVDGate = NewGate(0)
	}
	if c.GitHubGate == nil {
		c.GitHubGate = NewGate(0)
	}
}
