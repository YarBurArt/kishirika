package intel

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
)

// NVDFunc fetches the NVD candidate pool for a kernel version; the bool
// reports truncation. Candidates carry RangesMatch from CPE evaluation.
type NVDFunc func(ctx context.Context, version string) ([]CVE, bool, error)

// Lookup merges three feeds concurrently:
//   - OSV decides which CVEs actually affect the version (kernel CNA
//     branch ranges). NVD's CPE data alone over-matches badly: bare "*"
//     entries and start-only ranges flag old CVEs on every kernel.
//   - The NVD pool fills in metadata OSV leaves out. OSV's own severity
//     and references are kept: NVD records with no metrics must not
//     downgrade them.
//   - CISA KEV annotates matches.
//
// If OSV fails, the fallback is the NVD pool filtered by RangesMatch.
// Partial failures are carried in Result statuses; an error is returned
// only when both OSV and NVD fail.
func (c *Client) Lookup(ctx context.Context, version string, search NVDFunc) (Result, error) {
	if search == nil {
		search = c.SearchNVD
	}
	c.ensure()
	res := Result{Kernel: version}

	var (
		pool      []CVE
		truncated bool
		nvdErr    error
		osvCVEs   []CVE
		osvErr    error
		kev       map[string]KEVEntry
		kevCount  int
		kevErr    error
		wg        sync.WaitGroup
	)
	wg.Add(3)
	go func() {
		defer wg.Done()
		pool, truncated, nvdErr = search(ctx, version)
	}()
	go func() {
		defer wg.Done()
		osvCVEs, osvErr = c.SearchOSV(ctx, version)
	}()
	go func() {
		defer wg.Done()
		kev, kevCount, kevErr = c.KEV(ctx)
	}()
	wg.Wait()

	if nvdErr != nil {
		res.NVDStatus = "error: " + nvdErr.Error()
	} else {
		res.Truncated = truncated
	}
	if osvErr != nil {
		res.OSVStatus = "error: " + osvErr.Error()
	}

	res.CVEs = selectCVEs(pool, osvCVEs, osvErr != nil)

	if kevErr != nil {
		res.KEVStatus = "error: " + kevErr.Error()
	} else {
		res.KEVKernel = kevCount
		for i := range res.CVEs {
			if entry, ok := kev[strings.ToUpper(res.CVEs[i].ID)]; ok {
				res.CVEs[i].InKEV = true
				res.CVEs[i].Ransomware = entry.Ransomware
				res.KEVMatched++
			}
		}
	}

	slices.SortFunc(res.CVEs, func(a, b CVE) int {
		// Known-exploited first: PoC search spends its capped budget here.
		if a.InKEV != b.InKEV {
			if a.InKEV {
				return -1
			}
			return 1
		}
		if ra, rb := a.Severity.Rank(), b.Severity.Rank(); ra != rb {
			return rb - ra
		}
		if ca, cb := cvssOrZero(a.CVSS), cvssOrZero(b.CVSS); ca != cb {
			if ca > cb {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})

	if osvErr != nil && nvdErr != nil {
		return res, fmt.Errorf("OSV: %v; NVD: %v", osvErr, nvdErr)
	}
	return res, nil
}

// selectCVEs picks the final affected set. With a successful OSV answer
// that set is authoritative and the NVD pool only enriches metadata;
// without it, the pool's range-matched subset is the fallback.
func selectCVEs(pool, osvCVEs []CVE, osvFailed bool) []CVE {
	if osvFailed {
		var out []CVE
		for _, cve := range pool {
			if cve.RangesMatch {
				out = append(out, cve)
			}
		}
		return out
	}
	byID := make(map[string]CVE, len(pool))
	for _, cve := range pool {
		byID[strings.ToUpper(cve.ID)] = cve
	}
	out := make([]CVE, 0, len(osvCVEs))
	for _, cve := range osvCVEs {
		if extra, ok := byID[strings.ToUpper(cve.ID)]; ok {
			cve = enrichCVE(cve, extra)
		}
		out = append(out, cve)
	}
	return out
}

// enrichCVE fills only fields OSV left empty. Replacing the whole record
// would discard OSV severity/CVSS and references when NVD has no metrics.
func enrichCVE(base, extra CVE) CVE {
	if base.Description == "" {
		base.Description = extra.Description
	}
	if base.Severity == "" {
		base.Severity = extra.Severity
	}
	if base.CVSS == nil {
		base.CVSS = extra.CVSS
	}
	if base.Vector == "" {
		base.Vector = extra.Vector
	}
	if base.Published.IsZero() {
		base.Published = extra.Published
	}
	for _, ref := range extra.References {
		if !slices.Contains(base.References, ref) {
			base.References = append(base.References, ref)
		}
	}
	for _, ref := range extra.ExploitRefs {
		if !slices.Contains(base.ExploitRefs, ref) {
			base.ExploitRefs = append(base.ExploitRefs, ref)
		}
	}
	return base
}

func cvssOrZero(v *float64) float64 {
	if v == nil {
		return 0
	}
	return *v
}
