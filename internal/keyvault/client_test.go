package keyvault

import (
	"errors"
	"io"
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
