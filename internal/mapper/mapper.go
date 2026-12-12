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

// OPPath returns the human-readable 1Password path for display.
func OPPath(itemName, sectionTitle, fieldLabel string) string {
	if sectionTitle != "" {
		return itemName + "/" + sectionTitle + "/" + fieldLabel
	}
	return itemName + "/" + fieldLabel
}
