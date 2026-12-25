package mapper

import (
	"encoding/json"
	"maps"
	"os"
	"testing"
)

type contractCase struct {
	Item, Section, Field, Secret string
}

// TestNamingContract checks the naming contract shared with akv-to-op.
func TestNamingContract(t *testing.T) {
	data, err := os.ReadFile("../../testdata/naming-contract.json")
	if err != nil {
		t.Fatal(err)
	}
	var contract struct{ Cases []contractCase }
	if err := json.Unmarshal(data, &contract); err != nil {
		t.Fatal(err)
	}
	for _, c := range contract.Cases {
		if got := ToAKVName(c.Item, c.Section, c.Field); got != c.Secret {
			t.Errorf("ToAKVName(%q, %q, %q) = %q, want %q", c.Item, c.Section, c.Field, got, c.Secret)
		}
		want := map[string]string{TagItem: c.Item, TagField: c.Field}
		if c.Section != "" {
			want[TagSection] = c.Section
		}
		if got := LocationTags(c.Item, c.Section, c.Field); !maps.Equal(got, want) {
			t.Errorf("LocationTags(%q, %q, %q) = %v, want %v", c.Item, c.Section, c.Field, got, want)
		}
	}
}
