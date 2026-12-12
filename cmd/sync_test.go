package cmd

import (
	"context"
	"errors"
	"maps"
	"strings"
	"sync"
	"testing"

	"github.com/olohmann/op-to-akv/internal/keyvault"
	op "github.com/olohmann/op-to-akv/internal/onepassword"
)

// mockSecretClient simulates an Azure Key Vault for testing.
type mockSecretClient struct {
	mu       sync.Mutex
	secrets  map[string]string // current state: name → value
	compared int               // number of CompareSecret calls
	deleted  []string
	written  []string
	failOn   string // secret name whose operations fail
	listErr  error
}

func newMockClient(existing map[string]string) *mockSecretClient {
	return &mockSecretClient{secrets: maps.Clone(existing)}
}

func (m *mockSecretClient) CompareSecret(_ context.Context, name, value string) (keyvault.SecretStatus, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.compared++
	if name == m.failOn {
		return 0, errors.New("forbidden")
	}
	existing, ok := m.secrets[name]
	if !ok {
		return keyvault.SecretNew, nil
	}
	if existing == value {
		return keyvault.SecretUnchanged, nil
	}
	return keyvault.SecretChanged, nil
}

func (m *mockSecretClient) SetSecret(_ context.Context, name, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.secrets[name] = value
	m.written = append(m.written, name)
	return nil
}

func (m *mockSecretClient) ListSecrets(_ context.Context) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.listErr != nil {
		return nil, m.listErr
	}
	var names []string
	for k := range m.secrets {
		names = append(names, k)
	}
	return names, nil
}

func (m *mockSecretClient) DeleteSecret(_ context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.secrets, name)
	m.deleted = append(m.deleted, name)
	return nil
}

func statuses(actions []SyncAction) map[string]string {
	m := make(map[string]string, len(actions))
	for _, a := range actions {
		m[a.Name] = a.Status
	}
	return m
}

func checkStatuses(t *testing.T, actions []SyncAction, want map[string]string) {
	t.Helper()
	got := statuses(actions)
	if !maps.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// AKV has one matching, one changed and one orphaned secret; 1Password adds one new field.
func fixture() (*mockSecretClient, []SyncEntry) {
	mock := newMockClient(map[string]string{
		"myapp-admin-username": "alice",
		"myapp-db-password":    "old-pw",
		"orphan-secret":        "should-go",
	})
	entries := []SyncEntry{
		{OPPath: "myapp/admin-username", AKVName: "myapp-admin-username", Value: "alice"},
		{OPPath: "myapp/db-password", AKVName: "myapp-db-password", Value: "new-pw"},
		{OPPath: "myapp/admin-password", AKVName: "myapp-admin-password", Value: "secret123"},
	}
	return mock, entries
}

func TestPlanMirror_ShowsAllActionsWithoutWriting(t *testing.T) {
	mock, entries := fixture()

	actions, result, err := Plan(context.Background(), mock, entries, true)
	if err != nil {
		t.Fatal(err)
	}

	want := SyncResult{New: 1, Changed: 1, Unchanged: 1, Deleted: 1}
	if result != want {
		t.Errorf("got %+v, want %+v", result, want)
	}
	checkStatuses(t, actions, map[string]string{
		"myapp-admin-username": "unchanged",
		"myapp-db-password":    "changed",
		"myapp-admin-password": "new",
		"orphan-secret":        "delete",
	})
	if len(mock.deleted) != 0 || len(mock.written) != 0 {
		t.Errorf("plan must not modify AKV: deleted %v, written %v", mock.deleted, mock.written)
	}
}

func TestPlanWithoutMirror_NoDeletes(t *testing.T) {
	mock, entries := fixture()
	actions, result, err := Plan(context.Background(), mock, entries, false)
	if err != nil {
		t.Fatal(err)
	}
	if result.Deleted != 0 || statuses(actions)["orphan-secret"] != "" {
		t.Errorf("without mirror nothing may be deleted: %+v", result)
	}
}

func TestPlanMirror_ListErrorIsReturned(t *testing.T) {
	mock, entries := fixture()
	mock.listErr = errors.New("forbidden")
	if _, _, err := Plan(context.Background(), mock, entries, true); err == nil {
		t.Error("mirror must fail when AKV secrets cannot be listed, not silently skip deletions")
	}
}

func TestApply_ExecutesPlanWithoutComparingAgain(t *testing.T) {
	mock, entries := fixture()
	planned, _, err := Plan(context.Background(), mock, entries, true)
	if err != nil {
		t.Fatal(err)
	}
	comparedByPlan := mock.compared

	actions, result := Apply(context.Background(), mock, entries, planned)

	if mock.compared != comparedByPlan {
		t.Errorf("apply must reuse the plan, but compared %d more secrets", mock.compared-comparedByPlan)
	}
	want := SyncResult{New: 1, Changed: 1, Unchanged: 1, Deleted: 1}
	if result != want {
		t.Errorf("got %+v, want %+v", result, want)
	}
	checkStatuses(t, actions, map[string]string{
		"myapp-admin-username": "unchanged",
		"myapp-db-password":    "updated",
		"myapp-admin-password": "created",
		"orphan-secret":        "deleted",
	})
	if _, ok := mock.secrets["orphan-secret"]; ok {
		t.Error("orphan-secret should have been deleted")
	}
	if mock.secrets["myapp-db-password"] != "new-pw" || mock.secrets["myapp-admin-password"] != "secret123" {
		t.Errorf("values not written: %v", mock.secrets)
	}
}

func TestApply_CompareErrorsAreReportedAndSkipped(t *testing.T) {
	mock, entries := fixture()
	mock.failOn = "myapp-db-password"
	planned, planResult, err := Plan(context.Background(), mock, entries, false)
	if err != nil {
		t.Fatal(err)
	}
	if planResult.Errors != 1 {
		t.Fatalf("expected 1 plan error, got %+v", planResult)
	}

	_, result := Apply(context.Background(), mock, entries, planned)
	if result.Errors != 1 || result.New != 1 {
		t.Errorf("got %+v", result)
	}
	if mock.secrets["myapp-db-password"] != "old-pw" {
		t.Error("secret that failed to compare must not be written")
	}
}

func TestPlan_EmptyVaults(t *testing.T) {
	_, result, err := Plan(context.Background(), newMockClient(nil), []SyncEntry{
		{AKVName: "a-secret", Value: "val1"}, {AKVName: "b-secret", Value: "val2"},
	}, true)
	if err != nil || result.New != 2 || result.Deleted != 0 {
		t.Errorf("empty AKV: got %+v, %v", result, err)
	}

	_, result, err = Plan(context.Background(), newMockClient(map[string]string{"stale-a": "x", "stale-b": "y"}), nil, true)
	if err != nil || result.Deleted != 2 || result.New+result.Changed+result.Unchanged != 0 {
		t.Errorf("empty 1Password: got %+v, %v", result, err)
	}
}

func TestBuildEntries_Collisions(t *testing.T) {
	entries, warnings := BuildEntries([]op.Field{
		{ItemName: "myapp", FieldLabel: "db-password", Value: "1"},
		{ItemName: "myapp", FieldLabel: "DB Password", Value: "2"}, // same AKV name
		{ItemName: "postgres", SectionTitle: "AZURE", FieldLabel: "storage-account", Value: "3"},
	})
	if len(entries) != 2 || len(warnings) != 1 {
		t.Fatalf("got %d entries, %d warnings", len(entries), len(warnings))
	}
	if entries[0].Value != "1" || entries[1].AKVName != "postgres-azure-storage-account" {
		t.Errorf("unexpected entries: %+v", entries)
	}
}

func TestConfirmPrompt(t *testing.T) {
	tests := []struct {
		input string
		want  bool
	}{
		{"y\n", true},
		{"Y\n", true},
		{"yes\n", true},
		{"YES\n", true},
		{"n\n", false},
		{"no\n", false},
		{"\n", false},
		{"", false},
		{"yolo\n", false},
	}
	for _, tt := range tests {
		if got := confirmPrompt(strings.NewReader(tt.input)); got != tt.want {
			t.Errorf("confirmPrompt(%q) = %v, want %v", tt.input, got, tt.want)
		}
	}
}

func TestHasChanges(t *testing.T) {
	tests := []struct {
		name   string
		result SyncResult
		want   bool
	}{
		{"no changes", SyncResult{Unchanged: 5}, false},
		{"only errors", SyncResult{Errors: 1}, false},
		{"new secrets", SyncResult{New: 1}, true},
		{"changed secrets", SyncResult{Changed: 1}, true},
		{"deleted secrets", SyncResult{Deleted: 1}, true},
	}
	for _, tt := range tests {
		if got := tt.result.HasChanges(); got != tt.want {
			t.Errorf("HasChanges() %s: got %v, want %v", tt.name, got, tt.want)
		}
	}
}
