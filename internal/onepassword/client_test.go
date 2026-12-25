package onepassword

import "testing"

func TestIntegrationVersion(t *testing.T) {
	tests := map[string]string{
		"v1.2.3":                             "v1.2.3",
		"31e3bfd-dirty":                      "31e3bfd-dirty",
		"v1.2.3+dirty":                       "v1.2.3+dirty",
		"v0.0.0-20261212083700-ae8cc28abcde": "ae8cc28abcde",
		"v0.0.0-20261212083700-ae8cc28abcde+dirty":   "ae8cc28abcde",
		"v1.10.0-rc.1.0.20261212083700-ae8cc28abcde": "ae8cc28abcde",
	}
	for in, want := range tests {
		if got := integrationVersion(in); got != want {
			t.Errorf("integrationVersion(%q) = %q, want %q", in, got, want)
		}
	}
}
