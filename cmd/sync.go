package cmd

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/sync/errgroup"

	"github.com/olohmann/op-to-akv/internal/keyvault"
	"github.com/olohmann/op-to-akv/internal/mapper"
	op "github.com/olohmann/op-to-akv/internal/onepassword"
)

// compareConcurrency is the number of secrets compared with Key Vault in parallel.
const compareConcurrency = 8

var (
	dryRun bool
	mirror bool
	force  bool
)

var syncCmd = &cobra.Command{
	Use:   "sync",
	Short: "Sync secrets from 1Password vault to Azure Key Vault",
	Long: `Sync every field of a 1Password vault into Azure Key Vault.

Each field becomes the secret item[-section]-field (lowercased, characters
outside [a-z0-9-] replaced by "-"). The main field (credential, password or
value) of an item tagged akv/bare-name is named after the item alone:
backup-key instead of backup-key-password.

Every secret is tagged with its exact 1Password location (op-item,
op-section, op-field), which akv-to-op uses to restore it.`,
	RunE: runSync,
}

func init() {
	syncCmd.Flags().StringVar(&opVault, "op-vault", "", "1Password vault name")
	syncCmd.Flags().StringVar(&akvName, "akv-name", "", "Azure Key Vault name")
	syncCmd.Flags().BoolVar(&dryRun, "dry-run", false, "Show what would be synced without making changes")
	syncCmd.Flags().BoolVar(&mirror, "mirror", false, "Delete AKV secrets not present in the 1Password vault")
	syncCmd.Flags().BoolVar(&force, "force", false, "Apply changes without confirmation prompt")
}

// SyncEntry represents a single field to sync from 1Password to AKV.
type SyncEntry struct {
	OPPath  string
	AKVName string
	Value   string
	Tags    map[string]string // location tags (op-item, op-section, op-field)
}

// SyncResult holds the counts from a plan or sync operation.
type SyncResult struct {
	New       int
	Changed   int
	Retagged  int
	Unchanged int
	Deleted   int
	Errors    int
}

// HasChanges returns true if the result includes any modifications.
func (r SyncResult) HasChanges() bool {
	return r.New > 0 || r.Changed > 0 || r.Retagged > 0 || r.Deleted > 0
}

// SyncAction describes what happened or would happen to a single secret.
type SyncAction struct {
	Name   string
	Status string // plan: "new", "changed", "retag", "unchanged", "delete", "error"; apply: "created", "updated", "retagged", "unchanged", "deleted", "error"
	Error  error
	Tags   map[string]string // full tag set to write
}

func runSync(cmd *cobra.Command, args []string) error {
	ctx := cmd.Context()

	resolvedVault, err := resolveVault()
	if err != nil {
		return err
	}
	resolvedAKV, err := resolveAKV()
	if err != nil {
		return err
	}

	fmt.Printf("Source: 1Password vault %q\n", resolvedVault)
	fmt.Printf("Target: Azure Key Vault %q\n", resolvedAKV)
	if mirror {
		fmt.Println("Mode:   mirror (will delete extra AKV secrets)")
	}
	fmt.Println()

	fields, err := loadFields(ctx, resolvedVault)
	if err != nil {
		return err
	}
	entries, collisions := BuildEntries(fields)
	printWarnings(os.Stderr, collisions)

	akvClient, err := keyvault.NewClient(resolvedAKV)
	if err != nil {
		return err
	}

	planned, planResult, err := Plan(ctx, akvClient, entries, mirror)
	if err != nil {
		return err
	}

	if dryRun {
		printDryRunActions(os.Stdout, os.Stderr, planned)
		printDryRunSummary(os.Stdout, planResult)
		if planResult.Errors > 0 {
			return fmt.Errorf("%d secret(s) could not be compared", planResult.Errors)
		}
		return nil
	}

	// Without --force: preview changes and ask for confirmation
	if !force {
		printDryRunActions(os.Stdout, os.Stderr, planned)
		printPlanSummary(os.Stdout, planResult)

		if planResult.Errors > 0 {
			return fmt.Errorf("%d secret(s) could not be compared; nothing applied", planResult.Errors)
		}
		if !planResult.HasChanges() {
			fmt.Println("\nNo changes to apply.")
			return nil
		}

		fmt.Print("\nApply these changes? [y/N]: ")
		if !confirmPrompt(os.Stdin) {
			fmt.Println("Aborted.")
			return nil
		}
		fmt.Println()
	}

	actions, result := Apply(ctx, akvClient, entries, planned)
	printSyncActions(os.Stdout, os.Stderr, actions)
	printSyncSummary(os.Stdout, result)
	if result.Errors > 0 {
		return fmt.Errorf("%d secret(s) failed", result.Errors)
	}
	return nil
}

// loadFields reads all syncable fields of the 1Password vault.
func loadFields(ctx context.Context, vault string) ([]op.Field, error) {
	opClient, err := op.NewClient(ctx, Version())
	if err != nil {
		return nil, err
	}
	vaultID, err := opClient.GetVaultID(ctx, vault)
	if err != nil {
		return nil, err
	}
	fields, warnings, err := opClient.GetAllFields(ctx, vaultID)
	if err != nil {
		return nil, err
	}
	printWarnings(os.Stderr, warnings)

	items := make(map[string]struct{})
	for _, f := range fields {
		items[f.ItemName] = struct{}{}
	}
	fmt.Printf("Found %d items, %d fields\n\n", len(items), len(fields))
	return fields, nil
}

// BuildEntries maps fields to AKV secret names: item[-section]-field, or
// the item name alone for the main field of an item tagged
// mapper.BareNameTag. A field whose name is
// already taken by an earlier field is skipped and reported as a warning.
func BuildEntries(fields []op.Field) (entries []SyncEntry, warnings []string) {
	seen := make(map[string]string)
	for _, f := range fields {
		akvN := mapper.ToAKVName(f.ItemName, f.SectionTitle, f.FieldLabel)
		if f.Bare {
			akvN = mapper.BareAKVName(f.ItemName)
		}
		opPath := mapper.OPPath(f.ItemName, f.SectionTitle, f.FieldLabel)
		if prev, ok := seen[akvN]; ok {
			warnings = append(warnings, fmt.Sprintf("%q and %q both map to AKV name %q; the latter is ignored", prev, opPath, akvN))
			continue
		}
		seen[akvN] = opPath
		entries = append(entries, SyncEntry{
			OPPath: opPath, AKVName: akvN, Value: f.Value,
			Tags: mapper.LocationTags(f.ItemName, f.SectionTitle, f.FieldLabel),
		})
	}
	return entries, warnings
}

func printWarnings(w io.Writer, warnings []string) {
	for _, msg := range warnings {
		fmt.Fprintf(w, "  WARNING: %s\n", msg)
	}
	if len(warnings) > 0 {
		fmt.Fprintln(w)
	}
}

// confirmPrompt reads a line from r and returns true only for "y" or "yes".
func confirmPrompt(r io.Reader) bool {
	scanner := bufio.NewScanner(r)
	if !scanner.Scan() {
		return false
	}
	answer := strings.TrimSpace(scanner.Text())
	return strings.EqualFold(answer, "y") || strings.EqualFold(answer, "yes")
}

// Plan compares every entry with Key Vault (concurrently) and, in mirror
// mode, marks AKV secrets without a matching entry for deletion. Comparison
// failures become "error" actions; failing to list secrets for mirror mode
// is returned as an error because deletions could not be determined.
func Plan(ctx context.Context, client keyvault.SecretClient, entries []SyncEntry, mirrorMode bool) ([]SyncAction, SyncResult, error) {
	actions := make([]SyncAction, len(entries))
	var g errgroup.Group
	g.SetLimit(compareConcurrency)
	for i, e := range entries {
		g.Go(func() error {
			status, tags, err := client.CompareSecret(ctx, e.AKVName, e.Value, e.Tags)
			if err != nil {
				actions[i] = SyncAction{Name: e.AKVName, Status: "error", Error: err}
			} else {
				actions[i] = SyncAction{Name: e.AKVName, Status: status.String(), Tags: tags}
			}
			return nil
		})
	}
	_ = g.Wait() // per-entry errors are recorded in actions

	var result SyncResult
	for _, a := range actions {
		switch a.Status {
		case "new":
			result.New++
		case "changed":
			result.Changed++
		case "retag":
			result.Retagged++
		case "unchanged":
			result.Unchanged++
		case "error":
			result.Errors++
		}
	}

	if mirrorMode {
		extras, err := findExtras(ctx, client, entries)
		if err != nil {
			return nil, SyncResult{}, err
		}
		for _, name := range extras {
			actions = append(actions, SyncAction{Name: name, Status: "delete"})
			result.Deleted++
		}
	}

	return actions, result, nil
}

// Apply executes planned actions: new and changed secrets are written,
// outdated location tags are updated, "delete" secrets are deleted. Planning errors are carried over.
func Apply(ctx context.Context, client keyvault.SecretClient, entries []SyncEntry, planned []SyncAction) ([]SyncAction, SyncResult) {
	values := make(map[string]string, len(entries))
	for _, e := range entries {
		values[e.AKVName] = e.Value
	}

	var actions []SyncAction
	var result SyncResult
	fail := func(name string, err error) {
		actions = append(actions, SyncAction{Name: name, Status: "error", Error: err})
		result.Errors++
	}

	for _, p := range planned {
		switch p.Status {
		case "unchanged":
			actions = append(actions, p)
			result.Unchanged++
		case "error":
			fail(p.Name, p.Error)
		case "new", "changed":
			if err := client.SetSecret(ctx, p.Name, values[p.Name], p.Tags); err != nil {
				fail(p.Name, err)
				continue
			}
			if p.Status == "new" {
				actions = append(actions, SyncAction{Name: p.Name, Status: "created"})
				result.New++
			} else {
				actions = append(actions, SyncAction{Name: p.Name, Status: "updated"})
				result.Changed++
			}
		case "retag":
			if err := client.SetTags(ctx, p.Name, p.Tags); err != nil {
				fail(p.Name, err)
				continue
			}
			actions = append(actions, SyncAction{Name: p.Name, Status: "retagged"})
			result.Retagged++
		case "delete":
			if err := client.DeleteSecret(ctx, p.Name); err != nil {
				fail(p.Name, err)
				continue
			}
			actions = append(actions, SyncAction{Name: p.Name, Status: "deleted"})
			result.Deleted++
		}
	}

	return actions, result
}

// findExtras returns AKV secret names that are not in the synced entry set.
func findExtras(ctx context.Context, client keyvault.SecretClient, entries []SyncEntry) ([]string, error) {
	akvSecrets, err := client.ListSecrets(ctx)
	if err != nil {
		return nil, err
	}

	synced := make(map[string]struct{}, len(entries))
	for _, e := range entries {
		synced[e.AKVName] = struct{}{}
	}

	var extras []string
	for _, name := range akvSecrets {
		if _, ok := synced[name]; !ok {
			extras = append(extras, name)
		}
	}
	slices.Sort(extras)
	return extras, nil
}

func printDryRunActions(w, errW io.Writer, actions []SyncAction) {
	for _, a := range actions {
		if a.Status == "error" {
			fmt.Fprintf(errW, "  %-40s [error: %v]\n", a.Name, a.Error)
		} else {
			fmt.Fprintf(w, "  %-40s [%s]\n", a.Name, a.Status)
		}
	}
}

func printPlanSummary(w io.Writer, r SyncResult) {
	fmt.Fprintf(w, "\nSummary: %d new, %d changed, %d retag, %d unchanged, %d delete, %d errors\n",
		r.New, r.Changed, r.Retagged, r.Unchanged, r.Deleted, r.Errors)
}

func printDryRunSummary(w io.Writer, r SyncResult) {
	printPlanSummary(w, r)
	fmt.Fprintln(w, "Dry-run mode — no changes made. Run without --dry-run to apply.")
}

func printSyncActions(w, errW io.Writer, actions []SyncAction) {
	for _, a := range actions {
		switch a.Status {
		case "error":
			fmt.Fprintf(errW, "  %-40s ✗ error: %v\n", a.Name, a.Error)
		case "unchanged":
			fmt.Fprintf(w, "  %-40s - unchanged\n", a.Name)
		default:
			fmt.Fprintf(w, "  %-40s ✓ %s\n", a.Name, a.Status)
		}
	}
}

func printSyncSummary(w io.Writer, r SyncResult) {
	fmt.Fprintf(w, "\nSummary: %d created, %d updated, %d retagged, %d unchanged, %d deleted, %d errors\n",
		r.New, r.Changed, r.Retagged, r.Unchanged, r.Deleted, r.Errors)
}
