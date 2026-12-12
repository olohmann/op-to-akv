package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var mapCmd = &cobra.Command{
	Use:   "map",
	Short: "Print mapping table from 1Password paths to AKV secret names",
	Long:  "Reads the 1Password vault and prints the AKV secret name of every field (names only, no values). Azure is not contacted.",
	RunE:  runMap,
}

func init() {
	mapCmd.Flags().StringVar(&opVault, "op-vault", "", "1Password vault name")
}

func runMap(cmd *cobra.Command, args []string) error {
	ctx := cmd.Context()

	resolvedVault, err := resolveVault()
	if err != nil {
		return err
	}
	fmt.Printf("Source: 1Password vault %q\n\n", resolvedVault)

	fields, err := loadFields(ctx, resolvedVault)
	if err != nil {
		return err
	}
	entries, collisions := BuildEntries(fields)
	printWarnings(os.Stderr, collisions)

	fmt.Printf("  %-40s → %s\n", "1Password Path", "AKV Secret Name")
	fmt.Printf("  %-40s   %s\n", "----------------------------------------", "----------------------------------------")
	for _, e := range entries {
		fmt.Printf("  %-40s → %s\n", e.OPPath, e.AKVName)
	}
	return nil
}
