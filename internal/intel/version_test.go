package intel

import "testing"

func TestCompareVersion(t *testing.T) {
	tests := []struct {
		a, b string
		want int
	}{
		{"6.8.0", "6.8.0", 0},
		{"6.8", "6.8.0", 0}, // zero padding
		{"6.8.0", "6.8", 0},
		{"6.8.1", "6.8.0", 1},
		{"6.8.0", "6.8.1", -1},
		{"6.7.9", "6.8.0", -1},
		{"6.10.0", "6.9.9", 1}, // numeric, not lexical
		{"6.8rc1", "6.8.0", 0}, // suffix is cut
		{"6.8.0rc2", "6.8.0", 0},
		{"*", "*", 0},
		{"1", "1.0.0.0", 0},
	}
	for _, tt := range tests {
		if got := CompareVersion(tt.a, tt.b); got != tt.want {
			t.Errorf("CompareVersion(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.want)
		}
	}
}

func TestInRange(t *testing.T) {
	tests := []struct {
		name                                            string
		version, startIncl, startExcl, endIncl, endExcl string
		want                                            bool
	}{
		{"no bounds", "6.8.0", "", "", "", "", true},
		{"startIncl equal", "6.8.0", "6.8.0", "", "", "", true},
		{"startIncl below", "6.7.9", "6.8.0", "", "", "", false},
		{"startIncl above", "6.9.0", "6.8.0", "", "", "", true},
		{"startExcl equal", "6.8.0", "", "6.8.0", "", "", false},
		{"startExcl above", "6.8.1", "", "6.8.0", "", "", true},
		{"endIncl equal", "6.8.0", "", "", "6.8.0", "", true},
		{"endIncl above", "6.8.1", "", "", "6.8.0", "", false},
		{"endExcl equal", "6.8.0", "", "", "", "6.8.0", false},
		{"endExcl below", "6.7.9", "", "", "", "6.8.0", true},
		{"padding startExcl 6.8 == 6.8.0", "6.8.0", "", "6.8", "", "", false},
		{"padding endIncl 6.8 == 6.8.0", "6.8", "", "", "6.8.0", "", true},
		{"combined inside", "6.8.0", "6.7.0", "", "6.9.0", "", true},
		{"combined below", "6.6.9", "6.7.0", "", "6.9.0", "", false},
		{"combined above", "6.9.1", "6.7.0", "", "6.9.0", "", false},
	}
	for _, tt := range tests {
		if got := inRange(tt.version, tt.startIncl, tt.startExcl, tt.endIncl, tt.endExcl); got != tt.want {
			t.Errorf("%s: inRange(%q, %q, %q, %q, %q) = %v, want %v",
				tt.name, tt.version, tt.startIncl, tt.startExcl, tt.endIncl, tt.endExcl, got, tt.want)
		}
	}
}
