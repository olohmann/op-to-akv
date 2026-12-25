package keyvault

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"

	"github.com/olohmann/op-to-akv/internal/mapper"
)

// recoverTimeout bounds how long SetSecret waits for a soft-deleted secret
// to become available again after recovery.
const recoverTimeout = 2 * time.Minute

// SecretClient defines the operations used by the sync command.
type SecretClient interface {
	// CompareSecret compares a secret with AKV. tags are the location tags
	// the secret should carry; merged is the full tag set to write (tags
	// not managed by op-to-akv are kept).
	CompareSecret(ctx context.Context, name, value string, tags map[string]string) (status SecretStatus, merged map[string]string, err error)
	SetSecret(ctx context.Context, name, value string, tags map[string]string) error
	SetTags(ctx context.Context, name string, tags map[string]string) error
	ListSecrets(ctx context.Context) ([]string, error)
	DeleteSecret(ctx context.Context, name string) error
}

// Client wraps the Azure Key Vault secrets client.
type Client struct {
	inner *azsecrets.Client
}

// Verify Client implements SecretClient.
var _ SecretClient = (*Client)(nil)

// NewClient creates a new Azure Key Vault client using DefaultAzureCredential.
func NewClient(vaultName string) (*Client, error) {
	vaultURL := fmt.Sprintf("https://%s.vault.azure.net", vaultName)

	cred, err := azidentity.NewDefaultAzureCredential(nil)
	if err != nil {
		return nil, fmt.Errorf("creating Azure credential: %w", err)
	}

	client, err := azsecrets.NewClient(vaultURL, cred, nil)
	if err != nil {
		return nil, fmt.Errorf("creating Key Vault client: %w", err)
	}

	return &Client{inner: client}, nil
}

// SecretStatus represents the result of comparing a secret with AKV.
type SecretStatus int

const (
	SecretNew       SecretStatus = iota // Secret does not exist in AKV
	SecretUnchanged                     // Secret exists with the same value
	SecretChanged                       // Secret exists with a different value
	SecretRetag                         // Secret exists with the same value but outdated location tags
)

func (s SecretStatus) String() string {
	switch s {
	case SecretNew:
		return "new"
	case SecretUnchanged:
		return "unchanged"
	case SecretChanged:
		return "changed"
	case SecretRetag:
		return "retag"
	default:
		return "unknown"
	}
}

// CompareSecret checks whether the given secret name exists in AKV and
// whether its value and location tags match.
func (c *Client) CompareSecret(ctx context.Context, name, value string, tags map[string]string) (SecretStatus, map[string]string, error) {
	resp, err := c.inner.GetSecret(ctx, name, "", nil)
	if err != nil {
		if isNotFound(err) {
			return SecretNew, MergeTags(nil, tags), nil
		}
		return 0, nil, fmt.Errorf("getting secret %q: %w", name, err)
	}
	existing := fromAzureTags(resp.Tags)
	merged := MergeTags(existing, tags)

	switch {
	case resp.Value == nil || *resp.Value != value:
		return SecretChanged, merged, nil
	case !maps.Equal(existing, merged):
		return SecretRetag, merged, nil
	}
	return SecretUnchanged, merged, nil
}

// MergeTags returns existing with the location tags replaced by tags. Tags
// not managed by op-to-akv are kept.
func MergeTags(existing, tags map[string]string) map[string]string {
	merged := maps.Clone(existing)
	if merged == nil {
		merged = make(map[string]string, len(tags))
	}
	for _, k := range mapper.LocationTagKeys {
		delete(merged, k)
	}
	maps.Copy(merged, tags)
	return merged
}

func fromAzureTags(tags map[string]*string) map[string]string {
	m := make(map[string]string, len(tags))
	for k, v := range tags {
		if v != nil {
			m[k] = *v
		}
	}
	return m
}

func toAzureTags(tags map[string]string) map[string]*string {
	m := make(map[string]*string, len(tags))
	for k, v := range tags {
		m[k] = &v
	}
	return m
}

// ListSecrets returns the names of all non-managed secrets in the vault.
func (c *Client) ListSecrets(ctx context.Context) ([]string, error) {
	var names []string
	pager := c.inner.NewListSecretPropertiesPager(nil)
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("listing secrets: %w", err)
		}
		for _, props := range page.Value {
			if props.ID == nil {
				continue
			}
			// Skip managed secrets (e.g. certificate-backing secrets)
			if props.Managed != nil && *props.Managed {
				continue
			}
			names = append(names, props.ID.Name())
		}
	}
	return names, nil
}

// DeleteSecret deletes a secret from AKV. With soft-delete enabled (the
// default), the secret stays recoverable for the vault's retention period.
func (c *Client) DeleteSecret(ctx context.Context, name string) error {
	_, err := c.inner.DeleteSecret(ctx, name, nil)
	if err != nil {
		return fmt.Errorf("deleting secret %q: %w", name, err)
	}
	return nil
}

// SetSecret creates or updates a secret in AKV. A secret that was deleted
// earlier (e.g. by --mirror) and is still soft-deleted is recovered first,
// because its name cannot be reused otherwise.
func (c *Client) SetSecret(ctx context.Context, name, value string, tags map[string]string) error {
	params := azsecrets.SetSecretParameters{Value: &value, Tags: toAzureTags(tags)}
	_, err := c.inner.SetSecret(ctx, name, params, nil)
	if isDeletedButRecoverable(err) {
		if err := c.recover(ctx, name); err != nil {
			return fmt.Errorf("recovering soft-deleted secret %q: %w", name, err)
		}
		_, err = c.inner.SetSecret(ctx, name, params, nil)
	}
	if err != nil {
		return fmt.Errorf("setting secret %q: %w", name, err)
	}
	return nil
}

// SetTags replaces the tags of the current secret version without creating
// a new version.
func (c *Client) SetTags(ctx context.Context, name string, tags map[string]string) error {
	params := azsecrets.UpdateSecretPropertiesParameters{Tags: toAzureTags(tags)}
	if _, err := c.inner.UpdateSecretProperties(ctx, name, "", params, nil); err != nil {
		return fmt.Errorf("updating tags of secret %q: %w", name, err)
	}
	return nil
}

// recover starts recovery of a soft-deleted secret and waits until it is
// readable again (recovery completes asynchronously).
func (c *Client) recover(ctx context.Context, name string) error {
	if _, err := c.inner.RecoverDeletedSecret(ctx, name, nil); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, recoverTimeout)
	defer cancel()
	for {
		_, err := c.inner.GetSecret(ctx, name, "", nil)
		if err == nil {
			return nil
		}
		if !isNotFound(err) {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for recovery: %w", ctx.Err())
		case <-time.After(2 * time.Second):
		}
	}
}

func isNotFound(err error) bool {
	var respErr *azcore.ResponseError
	return errors.As(err, &respErr) && respErr.StatusCode == http.StatusNotFound
}

// isDeletedButRecoverable reports whether err is Key Vault's 409 for a name
// that belongs to a soft-deleted secret.
func isDeletedButRecoverable(err error) bool {
	var respErr *azcore.ResponseError
	return errors.As(err, &respErr) && respErr.StatusCode == http.StatusConflict &&
		strings.Contains(respErr.Error(), "ObjectIsDeletedButRecoverable")
}
