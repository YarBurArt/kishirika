package intel

import (
	"math"
	"strings"
)

// cvssBaseScore computes the CVSS v3.x base score from a vector string such
// as "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H". It returns 0 for
// unparsable or CVSS v4 vectors (different formula; callers keep the
// vector text and derive severity another way).
func cvssBaseScore(vector string) float64 {
	v := parseVector(vector)
	if v == nil {
		return 0
	}
	av := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
	ac := map[string]float64{"L": 0.77, "H": 0.44}
	ui := map[string]float64{"N": 0.85, "R": 0.62}
	cia := map[string]float64{"H": 0.56, "L": 0.22, "N": 0}
	prTable := map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	if v["S"] == "C" {
		prTable = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.50}
	}
	m := map[string]float64{
		"AV": av[v["AV"]],
		"AC": ac[v["AC"]],
		"UI": ui[v["UI"]],
		"C":  cia[v["C"]],
		"I":  cia[v["I"]],
		"A":  cia[v["A"]],
		"PR": prTable[v["PR"]],
	}
	if m["AV"] == 0 || m["AC"] == 0 || m["UI"] == 0 || m["PR"] == 0 {
		return 0
	}
	iscBase := 1 - (1-m["C"])*(1-m["I"])*(1-m["A"])
	exploitability := 8.22 * m["AV"] * m["AC"] * m["PR"] * m["UI"]
	var impact float64
	if v["S"] == "C" {
		impact = 7.52*(iscBase-0.029) - 3.25*math.Pow(iscBase-0.02, 15)
		if impact <= 0 {
			return 0
		}
		return roundup(min(1.08*(impact+exploitability), 10))
	}
	impact = 6.42 * iscBase
	if impact <= 0 {
		return 0
	}
	return roundup(min(impact+exploitability, 10))
}

func parseVector(vector string) map[string]string {
	parts := strings.Split(vector, "/")
	if len(parts) < 8 || (parts[0] != "CVSS:3.1" && parts[0] != "CVSS:3.0") {
		return nil
	}
	out := make(map[string]string, 8)
	for _, part := range parts[1:] {
		key, value, ok := strings.Cut(part, ":")
		if !ok {
			return nil
		}
		out[key] = value
	}
	for _, key := range []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"} {
		if _, ok := out[key]; !ok {
			return nil
		}
	}
	return out
}

// roundup is the CVSS "round up to one decimal" with the spec's precision guard.
func roundup(value float64) float64 {
	scaled := int(value*100000 + 0.5)
	return float64((scaled+9999)/10000) / 10
}
