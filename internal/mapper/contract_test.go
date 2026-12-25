package mapper

import (
	"encoding/json"
	"maps"
	"os"
	"testing"
)

type contract struct {
	Cases []struct {
		Item, Section, Field, Secret string
		Bare                         bool
	}
	MainField []struct {
		Fields []FieldRef
		Want   int
	}
}

// TestNamingContract checks the naming contract shared with akv-to-op.
func TestNamingContract(t *testing.T) {
	data, err := os.ReadFile("../../testdata/naming-contract.json")
	if err != nil {
		t.Fatal(err)
	}
	var c contract
	if err := json.Unmarshal(data, &c); err != nil {
		t.Fatal(err)
	}
	for _, tc := range c.Cases {
		got := ToAKVName(tc.Item, tc.Section, tc.Field)
		if tc.Bare {
			got = BareAKVName(tc.Item)
		}
		if got != tc.Secret {
			t.Errorf("%+v: secret name = %q", tc, got)
		}
		want := map[string]string{TagItem: tc.Item, TagField: tc.Field}
		if tc.Section != "" {
			want[TagSection] = tc.Section
		}
		if got := LocationTags(tc.Item, tc.Section, tc.Field); !maps.Equal(got, want) {
			t.Errorf("LocationTags(%q, %q, %q) = %v, want %v", tc.Item, tc.Section, tc.Field, got, want)
		}
	}
	for _, tc := range c.MainField {
		if got := MainField(tc.Fields); got != tc.Want {
			t.Errorf("MainField(%+v) = %d, want %d", tc.Fields, got, tc.Want)
		}
	}
}
