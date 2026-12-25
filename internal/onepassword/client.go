package onepassword

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/1password/onepassword-sdk-go"

	"github.com/olohmann/op-to-akv/internal/mapper"
)

// getAllBatchSize is the number of items fetched per Items().GetAll call.
const getAllBatchSize = 50

// Field represents a single extracted field from a 1Password item.
type Field struct {
	ItemName     string
	SectionTitle string
	FieldLabel   string
	Value        string
	// Bare marks the main field of an item tagged mapper.BareNameTag; it is
	// stored under the item name alone.
	Bare bool
}

// Client wraps the 1Password SDK client.
type Client struct {
	inner *onepassword.Client
}

// NewClient creates a new 1Password client using the OP_SERVICE_ACCOUNT_TOKEN
// env var. version is reported to 1Password as the integration version.
func NewClient(ctx context.Context, version string) (*Client, error) {
	token := os.Getenv("OP_SERVICE_ACCOUNT_TOKEN")
	if token == "" {
		return nil, errors.New("OP_SERVICE_ACCOUNT_TOKEN environment variable is not set")
	}

	client, err := onepassword.NewClient(
		ctx,
		onepassword.WithServiceAccountToken(token),
		onepassword.WithIntegrationInfo("op-to-akv", integrationVersion(version)),
	)
	if err != nil {
		return nil, fmt.Errorf("creating 1Password client: %w", err)
	}

	return &Client{inner: client}, nil
}

// GetVaultID finds a vault by name and returns its ID.
func (c *Client) GetVaultID(ctx context.Context, vaultName string) (string, error) {
	vaults, err := c.inner.Vaults().List(ctx)
	if err != nil {
		return "", fmt.Errorf("listing vaults: %w", err)
	}

	for _, v := range vaults {
		if v.Title == vaultName {
			return v.ID, nil
		}
	}

	return "", fmt.Errorf("vault %q not found", vaultName)
}

// GetAllFields retrieves all non-empty fields of all active (non-archived)
// items in the vault. Items are fetched in batches to keep the number of API
// calls (and thus service account rate limit usage) low. One-time password
// fields are skipped and reported in warnings.
func (c *Client) GetAllFields(ctx context.Context, vaultID string) (fields []Field, warnings []string, err error) {
	activeOnly := onepassword.NewItemListFilterTypeVariantByState(&onepassword.ItemListFilterByStateInner{Active: true})
	overviews, err := c.inner.Items().List(ctx, vaultID, activeOnly)
	if err != nil {
		return nil, nil, fmt.Errorf("listing items: %w", err)
	}

	titles := make(map[string]string, len(overviews))
	ids := make([]string, 0, len(overviews))
	for _, ov := range overviews {
		if ov.State == onepassword.ItemStateArchived {
			continue
		}
		titles[ov.ID] = ov.Title
		ids = append(ids, ov.ID)
	}

	for batch := range slices.Chunk(ids, getAllBatchSize) {
		resp, err := c.inner.Items().GetAll(ctx, vaultID, batch)
		if err != nil {
			return nil, nil, fmt.Errorf("getting items: %w", err)
		}
		for i, r := range resp.IndividualResponses {
			if r.Error != nil {
				// Deleted between List and GetAll: nothing to sync.
				if r.Error.Type == onepassword.ItemsGetAllErrorTypeVariantItemNotFound {
					continue
				}
				title := ""
				if i < len(batch) {
					title = titles[batch[i]]
				}
				return nil, nil, fmt.Errorf("getting item %q: %s", title, r.Error.Type)
			}
			if r.Content != nil {
				f, w := itemFields(*r.Content)
				fields = append(fields, f...)
				warnings = append(warnings, w...)
			}
		}
	}

	return fields, warnings, nil
}

// itemFields extracts the syncable fields of one item.
func itemFields(item onepassword.Item) (fields []Field, warnings []string) {
	sectionTitles := make(map[string]string, len(item.Sections))
	for _, s := range item.Sections {
		sectionTitles[s.ID] = s.Title
	}

	for _, f := range item.Fields {
		if f.Title == "" || f.Value == "" {
			continue
		}
		if f.FieldType == onepassword.ItemFieldTypeTOTP {
			warnings = append(warnings, fmt.Sprintf("skipping OTP field %q in item %q", f.Title, item.Title))
			continue
		}

		sectionTitle := ""
		if f.SectionID != nil && *f.SectionID != "" {
			sectionTitle = sectionTitles[*f.SectionID]
		}

		fields = append(fields, Field{
			ItemName:     item.Title,
			SectionTitle: sectionTitle,
			FieldLabel:   f.Title,
			Value:        f.Value,
		})
	}

	if mapper.HasBareNameTag(item.Tags) {
		refs := make([]mapper.FieldRef, len(fields))
		for i, f := range fields {
			refs[i] = mapper.FieldRef{Section: f.SectionTitle, Label: f.FieldLabel}
		}
		if i := mapper.MainField(refs); i >= 0 {
			fields[i].Bare = true
		} else {
			warnings = append(warnings, fmt.Sprintf("item %q is tagged %q but has no %s field outside a section; using normal names",
				item.Title, mapper.BareNameTag, strings.Join(mapper.MainFieldLabels, ", ")))
		}
	}
	return fields, warnings
}

// maxIntegrationVersion is the longest integration version 1Password accepts.
const maxIntegrationVersion = 20

// integrationVersion shortens version to what 1Password accepts. Pseudo-
// versions such as v0.0.0-20261212083700-ae8cc28abcde+dirty (stamped by
// "go build" and by "go install" of an untagged commit) become the commit hash.
func integrationVersion(version string) string {
	if len(version) <= maxIntegrationVersion {
		return version
	}
	version, _, _ = strings.Cut(version, "+")
	if len(version) > maxIntegrationVersion {
		version = version[strings.LastIndex(version, "-")+1:]
	}
	return version[:min(len(version), maxIntegrationVersion)]
}
