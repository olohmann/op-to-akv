package mapper

import (
	"strings"
	"testing"
)

func TestToAKVName(t *testing.T) {
	tests := []struct {
		item, section, field string
		want                 string
	}{
		{"myapp", "", "admin-username", "myapp-admin-username"},
		{"postgres", "AZURE", "storage-account", "postgres-azure-storage-account"},
		{"Billing API", "", "Client ID", "billing-api-client-id"},
		{"my item", "", "my field!", "my-item-my-field-"},
		{strings.Repeat("a", 200), "", "field", strings.Repeat("a", 127)},
	}
	for _, tt := range tests {
		if got := ToAKVName(tt.item, tt.section, tt.field); got != tt.want {
			t.Errorf("ToAKVName(%q, %q, %q) = %q, want %q", tt.item, tt.section, tt.field, got, tt.want)
		}
	}
}

func TestOPPath(t *testing.T) {
	tests := []struct {
		item, section, field string
		want                 string
	}{
		{"myapp", "", "admin-username", "myapp/admin-username"},
		{"postgres", "AZURE", "storage-account", "postgres/AZURE/storage-account"},
	}
	for _, tt := range tests {
		if got := OPPath(tt.item, tt.section, tt.field); got != tt.want {
			t.Errorf("OPPath(%q, %q, %q) = %q, want %q", tt.item, tt.section, tt.field, got, tt.want)
		}
	}
}

func TestLocationTags_TooLong(t *testing.T) {
	if got := LocationTags(strings.Repeat("a", 257), "", "f"); got != nil {
		t.Errorf("got %v, want nil", got)
	}
}
