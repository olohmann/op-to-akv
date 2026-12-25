package mapper

import (
	"regexp"
	"strings"
)

var invalidChars = regexp.MustCompile(`[^a-zA-Z0-9-]`)

// ToAKVName converts a 1Password reference path to an AKV secret name.
// Input:  "myapp", "", "admin-username" → "myapp-admin-username"
// Input:  "postgres", "AZURE", "storage-account" → "postgres-azure-storage-account"
func ToAKVName(itemName, sectionTitle, fieldLabel string) string {
	parts := []string{itemName}
	if sectionTitle != "" {
		parts = append(parts, sectionTitle)
	}
	parts = append(parts, fieldLabel)

	name := strings.Join(parts, "-")
	name = strings.ToLower(name)
	name = invalidChars.ReplaceAllString(name, "-")

	if len(name) > 127 {
		name = name[:127]
	}
	return name
}

// Tag keys stored on every secret op-to-akv writes. They record the exact
// 1Password location, which the flat secret name cannot, so akv-to-op can
// restore it. Keep in sync with akv-to-op.
const (
	TagItem    = "op-item"
	TagSection = "op-section"
	TagField   = "op-field"
)

// LocationTagKeys are all tag keys managed by op-to-akv.
var LocationTagKeys = []string{TagItem, TagSection, TagField}

// maxTagValue is the maximum length of a Key Vault tag value.
const maxTagValue = 256

// LocationTags returns the location tags of a field (op-section only if the
// field is in a section), or nil if a value does not fit into a tag.
func LocationTags(itemName, sectionTitle, fieldLabel string) map[string]string {
	tags := map[string]string{TagItem: itemName, TagField: fieldLabel}
	if sectionTitle != "" {
		tags[TagSection] = sectionTitle
	}
	for _, v := range tags {
		if len(v) > maxTagValue {
			return nil
		}
	}
	return tags
}

// OPPath returns the human-readable 1Password path for display.
func OPPath(itemName, sectionTitle, fieldLabel string) string {
	if sectionTitle != "" {
		return itemName + "/" + sectionTitle + "/" + fieldLabel
	}
	return itemName + "/" + fieldLabel
}
