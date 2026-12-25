<div align="center">

# 🔐 op-to-akv

**Sync 1Password items into Azure Key Vault: every field becomes a secret.**

[![CI](https://github.com/olohmann/op-to-akv/actions/workflows/ci.yml/badge.svg)](https://github.com/olohmann/op-to-akv/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/github/go-mod/go-version/olohmann/op-to-akv)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

</div>

---

`op-to-akv` reads every item of a **1Password** vault and writes each field as an individual secret in **Azure Key Vault**. The 1Password vault is the single source of truth. Your workloads (Kubernetes External Secrets, App Service, Functions, pipelines, …) can then consume the secrets through Key Vault.

Need the other direction? [**akv-to-op**](https://github.com/olohmann/akv-to-op) syncs Key Vault back into 1Password with the same naming convention:

```mermaid
flowchart LR
    OP["🔐 1Password vault<br/><code>myapp / db-password</code>"]
    AKV["☁️ Azure Key Vault<br/><code>myapp-db-password</code>"]
    OP -- "op-to-akv" --> AKV
    AKV -- "akv-to-op" --> OP
```

## ✨ Features

- 🧭 **Predictable names**: `item[-section]-field`, lowercased and Key Vault-safe.
- 👀 **Preview first**: `map` and `--dry-run` show exactly what will change, and nothing is applied without `y/N` unless you pass `--force`.
- 🪞 **Mirror mode**: optionally deletes Key Vault secrets that no longer exist in 1Password. Deletes are soft (recoverable), and certificate-backed secrets are never touched.
- ♻️ **Soft-delete aware**: re-adding a secret that was deleted earlier recovers it automatically instead of failing with a conflict.
- 🗄️ **Only live data**: archived items and one-time password fields are skipped. Name collisions are reported, never silently overwritten.
- ⚡ **Fast and rate-limit friendly**: 1Password items are read in batches, Key Vault is compared in parallel, and every secret is read only once per run.
- 🔒 **Secure defaults**: values are never printed, and you get a warning if your config file is readable by others.

## 🚀 Quick start

```bash
# 1. Install
go install github.com/olohmann/op-to-akv@latest

# 2. Authenticate
export OP_SERVICE_ACCOUNT_TOKEN="ops_..."   # 1Password service account (read)
az login                                    # or AZURE_CLIENT_ID / AZURE_CLIENT_SECRET / AZURE_TENANT_ID

# 3. See the resulting secret names (does not contact Azure)
op-to-akv map --op-vault my-vault

# 4. Preview, then sync
op-to-akv sync --op-vault my-vault --akv-name my-keyvault --dry-run
op-to-akv sync --op-vault my-vault --akv-name my-keyvault
```

## 📦 Installation

| Method | Command |
|---|---|
| Go | `go install github.com/olohmann/op-to-akv@latest` |
| From source | `git clone https://github.com/olohmann/op-to-akv && cd op-to-akv && make install` |

`make install` builds a version-stamped binary and installs it into `~/.local/bin`. To install somewhere else, use `make install PREFIX=/usr/local` or `make install INSTALL_DIR=~/bin`. `make uninstall` removes it again.

Requires Go 1.27.5 or later; older Go versions download a matching toolchain automatically. Check the installed version with `op-to-akv --version`.

## 🧭 Naming convention

Each 1Password item/section/field path becomes one Key Vault secret:

| 1Password path | Key Vault secret |
|---|---|
| `myapp/admin-username` | `myapp-admin-username` |
| `myapp/db-password` | `myapp-db-password` |
| `postgres/AZURE/storage-account` | `postgres-azure-storage-account` |
| `Billing API/Client ID` | `billing-api-client-id` |
| `backup-key/password`, item tagged `akv/bare-name` | `backup-key` ([see below](#secrets-named-after-the-item-akvbare-name)) |

- Names are lowercased, every character outside `[a-z0-9-]` becomes `-`, and names are truncated to 127 characters.
- Empty fields, one-time passwords (with a warning) and archived items are skipped.
- If two fields map to the same name, the first one wins and the collision is reported.
- Each secret is tagged with its exact 1Password location: `op-item`, `op-section` (if the field is in a section) and `op-field`. The flat name loses where the item name ends, as well as casing and spaces; with these tags [akv-to-op](https://github.com/olohmann/akv-to-op) restores exactly the original item, section and field. Other tags on a secret are kept. Outdated location tags are fixed without creating a new secret version (`[retag]`). Both tools test against the same [naming contract](testdata/naming-contract.json).

### Secrets named after the item (`akv/bare-name`)

Some secrets are a single value, such as an encryption key or a token, and are best named after the item alone: `backup-key` instead of `backup-key-password`. Mark such an item in 1Password with the **item tag `akv/bare-name`**; both tools then agree on the name:

| 1Password item | Key Vault secret |
|---|---|
| `backup-key` with field `password`, **not tagged** | `backup-key-password` |
| `backup-key` with field `password`, tagged `akv/bare-name` | `backup-key` |
| `Billing API` with fields `credential` and `url`, tagged `akv/bare-name` | `billing-api` (credential) and `billing-api-url` |

- Only the item's **main field** gets the item name: the first field outside a section labelled `credential`, else `password`, else `value` (case-insensitive). All other fields keep the `item[-section]-field` name.
- An item that is tagged but has no main field is synced with the normal names, with a warning.
- The tag is explicit on purpose: items that look alike (say, two *Password* items with one `password` field each) may be named either way in an existing Key Vault, and guessing would rename secrets that workloads already read.
- [akv-to-op](https://github.com/olohmann/akv-to-op) adds the tag itself when it maps a secret named after an item to that item's main field, so syncing in either direction keeps one secret.
- **Switching an item over** renames its Key Vault secret from `item-password` to `item`. Update whatever reads the secret, then remove the old one with `op-to-akv sync --mirror` (soft delete, recoverable). Until then, akv-to-op maps both names to the main field and ignores the old one with a warning if both exist.

## ⚙️ Configuration

### Config file

Create `~/.config/op-to-akv/config.yaml` (or pass a path with `--config`):

```yaml
# Authentication (optional; environment variables take precedence)
op-service-account-token: "ops_..."
azure-client-id: "00000000-0000-0000-0000-000000000000"
azure-client-secret: "..."
azure-tenant-id: "00000000-0000-0000-0000-000000000000"

# Defaults for --op-vault and --akv-name
op-vault: "my-vault"
akv-name: "my-keyvault"
```

> [!IMPORTANT]
> This file holds credentials. Keep it private with `chmod 600 ~/.config/op-to-akv/config.yaml`; op-to-akv warns if other users can read it.

With `op-vault` and `akv-name` set, `op-to-akv sync` needs no flags. Flags take precedence over the config file.

### Environment variables

| Variable | Description |
|---|---|
| `OP_SERVICE_ACCOUNT_TOKEN` | 1Password [service account](https://developer.1password.com/docs/service-accounts/) token |
| `AZURE_CLIENT_ID` | Azure service principal client ID |
| `AZURE_CLIENT_SECRET` | Azure service principal client secret |
| `AZURE_TENANT_ID` | Azure tenant ID |

Azure authentication uses [`DefaultAzureCredential`](https://learn.microsoft.com/azure/developer/go/azure-sdk-authentication), so `az login`, managed identity and workload identity all work too.

### Required permissions

| System | Permission |
|---|---|
| Azure Key Vault | Write secrets: RBAC role **Key Vault Secrets Officer**, or access policy `get`, `list`, `set`, `delete` + `recover` |
| 1Password | Service account with **read** access to the source vault |

## 🛠️ Usage

### `sync`

Without `--force`, a preview is shown and you confirm with `y/N`:

```console
$ op-to-akv sync --op-vault my-vault --akv-name my-keyvault
Source: 1Password vault "my-vault"
Target: Azure Key Vault "my-keyvault"

Found 2 items, 4 fields

  myapp-admin-username                     [unchanged]
  myapp-db-password                        [changed]
  myapp-jwt-secret                         [new]
  postgres-azure-storage-account           [unchanged]

Summary: 1 new, 1 changed, 0 retag, 2 unchanged, 0 delete, 0 errors

Apply these changes? [y/N]:
```

| Flag | Description |
|---|---|
| `--dry-run` | Show what would be synced, then exit |
| `--mirror` | Also delete Key Vault secrets that have no 1Password field |
| `--force` | Apply without confirmation, e.g. for CI/automation |

### 🪞 Mirror

`--mirror` makes Key Vault an exact mirror of the 1Password vault: secrets without a corresponding field are deleted. Preview first:

```bash
op-to-akv sync --op-vault my-vault --akv-name my-keyvault --mirror --dry-run
```

> [!NOTE]
> With soft-delete enabled (the Azure default), deleted secrets stay recoverable for the vault's retention period. If a field is added back to 1Password later, op-to-akv recovers the secret and updates its value.

### 🗺️ `map`

Print the name mapping table. It only reads 1Password; Azure is not contacted and no values are printed:

```bash
op-to-akv map --op-vault my-vault
```

## 🧑‍💻 Development

```bash
make          # fmt, vet, lint, test, vuln, build
make test     # tests with the race detector
make build    # version-stamped binary (from git describe)
make install  # build and install to ~/.local/bin
make lint     # golangci-lint (pinned, via go run; nothing to install)
make vuln     # govulncheck (pinned, via go run)
make fmt      # gofumpt + goimports
```

On every push and pull request, CI runs vet, tests, golangci-lint and govulncheck. Dependabot keeps Go modules and GitHub Actions up to date.

## 📄 License

[MIT](LICENSE)
