package onepassword

import (
	"testing"

	"github.com/1password/onepassword-sdk-go"
)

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

func TestItemFields_BareNameTag(t *testing.T) {
	item := onepassword.Item{Title: "backup-key", Tags: []string{"AKV/Bare-Name"}, Fields: []onepassword.ItemField{
		{Title: "username", Value: "u"},
		{Title: "password", Value: "p"},
	}}
	fields, warnings := itemFields(item)
	if len(warnings) != 0 || fields[0].Bare || !fields[1].Bare {
		t.Errorf("main field must be bare: %+v, %v", fields, warnings)
	}

	item.Fields = []onepassword.ItemField{{Title: "api-key", Value: "k"}}
	fields, warnings = itemFields(item)
	if len(warnings) != 1 || fields[0].Bare {
		t.Errorf("tagged item without main field must warn: %+v, %v", fields, warnings)
	}
}
