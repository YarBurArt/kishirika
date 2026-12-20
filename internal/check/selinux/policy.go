package selinux

import (
	"context"
	"slices"
	"strings"

	"github.com/YarBurArt/kishirika/internal/check"
)

type PolicyReader interface {
	PolicyModules(ctx context.Context) ([]string, error)
	PermissiveDomains(ctx context.Context) ([]string, error)
}

func PolicyFindings(ctx context.Context, r PolicyReader) []check.Finding {
	if r == nil {
		return nil
	}

	modules, modErr := r.PolicyModules(ctx)
	domains, domErr := r.PermissiveDomains(ctx)

	unconfined := check.Finding{
		Family:    Family,
		Key:       "policy.unconfined",
		Expect:    "absent",
		Severity:  check.Medium,
		Rationale: "The unconfined module lets domains escape SELinux confinement.",
	}
	if modErr != nil {
		unconfined.Status = check.Skip
		unconfined.Reason = reason(modErr)
	} else {
		unconfined.Actual = "absent"
		unconfined.Status = check.Pass
		if hasModule(modules, "unconfined") {
			unconfined.Actual = "loaded"
			unconfined.Status = check.Fail
		}
	}

	permissive := check.Finding{
		Family:    Family,
		Key:       "policy.permissive_domains",
		Expect:    "none",
		Severity:  check.High,
		Rationale: "Permissive domains log denials instead of blocking them.",
	}
	if domErr != nil {
		permissive.Status = check.Skip
		permissive.Reason = reason(domErr)
	} else {
		permissive.Actual = "none"
		permissive.Status = check.Pass
		if len(domains) > 0 {
			permissive.Actual = strings.Join(domains, ",")
			permissive.Status = check.Fail
		}
	}

	return []check.Finding{unconfined, permissive}
}

func hasModule(modules []string, name string) bool {
	return slices.Contains(modules, name)
}
