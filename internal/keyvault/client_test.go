package keyvault

import (
	"errors"
	"io"
	"maps"
	"net/http"
	"strings"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/runtime"
)

func responseError(status int, body string) error {
	req, _ := http.NewRequest(http.MethodPut, "https://example.vault.azure.net/secrets/x", http.NoBody)
	return runtime.NewResponseError(&http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	})
}

func TestIsDeletedButRecoverable(t *testing.T) {
	deleted := responseError(http.StatusConflict,
		`{"error":{"code":"Conflict","message":"Secret x is currently in a deleted but recoverable state","innererror":{"code":"ObjectIsDeletedButRecoverable"}}}`)
	if !isDeletedButRecoverable(deleted) {
		t.Error("soft-deleted conflict not detected")
	}
	otherConflict := responseError(http.StatusConflict, `{"error":{"code":"Conflict","message":"something else"}}`)
	if isDeletedButRecoverable(otherConflict) || isDeletedButRecoverable(errors.New("boom")) || isDeletedButRecoverable(nil) {
		t.Error("false positive")
	}
}

func TestMergeTags(t *testing.T) {
	existing := map[string]string{"owner": "tf", "op-item": "old", "op-section": "stale", "op-field": "f"}
	got := MergeTags(existing, map[string]string{"op-item": "new", "op-field": "f"})
	want := map[string]string{"owner": "tf", "op-item": "new", "op-field": "f"}
	if !maps.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if existing["op-item"] != "old" {
		t.Error("existing must not be modified")
	}
	// Values too long for a tag: location tags are removed, not left stale.
	if got := MergeTags(existing, nil); !maps.Equal(got, map[string]string{"owner": "tf"}) {
		t.Errorf("got %v", got)
	}
}
