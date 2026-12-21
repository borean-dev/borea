# Borea DevSecOps & MCP Server

Static security checks and one unified 9-tool MCP server for infrastructure, application config, and AI coding agents.

Borea 2.4.0 reports the file, line, severity, rule, mapped compliance controls, and suggested fix. Local scans do not upload source or require an account. The CLI ships 405 rules across 28 engines with zero runtime npm dependencies, verified on a [312-case Canonical + Evasion Buffs benchmark](https://borean.dev/devsecops/benchmark/) (100% precision, 100% recall, 0% evasion).

- **Borea MCP Guide & Live Simulator:** [borean.dev/mcp](https://borean.dev/mcp/)
- **Browser Workbench & 395-Rule Reference:** [borean.dev/devsecops](https://borean.dev/devsecops/) · [Rule Catalog](https://borean.dev/devsecops/rules/)
- **Editor Extension (Cursor, Windsurf, VSCodium, VS Code):** [Borea Inline Guard on Open VSX](https://open-vsx.org/extension/borean-dev/borea-inline-guard)
- **Org Governance Plane (Policy Sync, Deltas, Waiver Inbox, Audit Evidence):** [governance.borean.dev](https://governance.borean.dev/)

## Install in 10 seconds

**macOS, Linux, WSL & CI (zero npm, zero Homebrew):**

```sh
curl -fsSL https://borean.dev/install.sh | sh
```

**Homebrew (macOS & Linux):**

```sh
brew install borean-dev/tap/borea
```

**Connect Borea MCP to your AI coding agent (9 security tools in one stdio server):**

- **Cursor:** [Install Borea MCP in Cursor](cursor://anysphere.cursor-deeplink/mcp/install?name=borea&config=eyJjb21tYW5kIjoiYm9yZWEiLCJhcmdzIjpbIm1jcCJdfQ==)
- **VS Code / GitHub Copilot:** [Install Borea MCP in VS Code](vscode:mcp/install?%7B%22name%22%3A%22borea%22%2C%22command%22%3A%22borea%22%2C%22args%22%3A%5B%22mcp%22%5D%7D)
- **Claude Code (MCP + PreToolUse security hook):**
  ```sh
  claude mcp add borea -- borea mcp
  borea hook install --profile agent
  ```

**Run your first local scan:**

```sh
borea scan .
borea scan . --profile fast
borea scan infra migrations --only SGBrake,DDLWatch --fail-on medium
borea scan . --format sarif --fail-on none > borea.sarif
borea bench --buffs
```

## Commands

| Command | What it does |
| --- | --- |
| `borea scan [paths...]` | Scan files or directories, defaulting to the current directory. |
| `borea fix [paths...]` | Apply verified edits. `--dry-run` previews a redacted diff without writing. |
| `borea aibom [paths...]` | Export a CycloneDX 1.6 AI inventory. Use `--output bom.json` or `--format text`. |
| `borea diff old.yaml new.yaml` | Compare OpenAPI 3.0/3.1 (JSON or YAML) or compare two `.proto` files. |
| `borea init` | Inspect the repository and create `.borea.toml` without overwriting an existing file. |
| `borea init --pr` | Prepare CI, a baseline and agent guardrails on `borea/setup-devsecops`. Preview with `--dry-run`; add `--warn-only` for nonblocking checks. |
| `borea baseline [paths...]` | Save active finding fingerprints. Use `--output` to choose the file. |
| `borea rules --engine GHALint --severity high` | List rule descriptions. Add `--json` for structured output. |
| `borea explain GHALint/GA001` | Show the rule, why it matters and how to fix it. Qualify rule IDs shared by two engines. |
| `borea check example.com` | Check public SPF, DMARC, MTA-STS, TLS, HTTP headers and external HTML asset integrity. |
| `borea mcp` | Serve nine Borea MCP tools over standard input and output. |
| `borea mcp-probe` | Inspect a live MCP server's tool inventory over stdio or Streamable HTTP. |
| `borea hook install` | Add guardrails for Claude Code, Cursor, repository agent instructions and Git. |
| `borea hook check` | Check proposed Claude Code tool inputs before they run. |
| `borea mcp-lock generate` / `verify` | Save or check a SHA-256 lock for MCP servers and tools. |
| `borea push --url <url> --repo <owner/repo>` | Send a scan report to a governance service. |
| `borea policy pull --url <url>` | Download repository policy from a governance service. |
| `borea bench` | Run the canonical benchmark locally. Add `--buffs` for the cases with format changes. |

Use `--only` or `--exclude` with comma-separated engine names. `--changed-only` checks the working tree against `HEAD`; put an explicit ref after the flag to check against a different base. Git-ignored files, generated directories and symlinks are skipped during traversal. You can pass a regular file directly to check it even when Git ignores it.

Reports are `text`, `json`, `sarif`, `markdown`, `html`, `junit`, `github`, `agent` or `avid`. `--no-color` disables terminal color and `--quiet` hides normal output. Exit codes are **0** for pass, **1** for invalid input or an operational error, and **2** for findings at `--fail-on`, MCP lock drift, or a benchmark mismatch. The default threshold is `high`. Use `none` to report findings without failing on severity.

JSON, agent, and Markdown reports distinguish **complete**, **partial**, and **skipped** coverage. Check the file counts, engines run, skipped engines, and reasons before relying on the absence of findings. A directory excluded before traversal is reported as a scope limit, not a guessed file count.

`borea scan --format aibom` emits the same inventory as `borea aibom`, with normal scan thresholds. The dependency graph links skill and MCP declarations to servers, tools and network origins. Dynamic bindings and undiscovered runtime tools are **unknown**, not verified safe. No commands are executed or endpoints contacted.

### Scan profiles

| `--profile` | Default coverage | Fails at |
| --- | --- | --- |
| `fast` | 15 engines for cloud, Kubernetes, CI, SQL, Nginx, environment, skills and AI configuration | High |
| `agent` | SkillGuard, MCPGuard, LLMGate, GHALint, EnvGuard, LicGuard and WebhookSec | High |
| `compliance` | All 28 engines with SOC 2, ISO 27001, HIPAA and PCI mappings | Repository threshold or high |
| `strict` | All 28 engines | Low |

Explicit `--only`, `--exclude`, `--compliance`, and `--fail-on` let you adjust a profile. Repository rule settings and waivers still apply. The same profile names work with `borea hook install --profile` and the GitHub Action's `profile` input.

## Agent guardrails

The [Borea security skill](skills/borea-security/SKILL.md) guides deterministic reviews. SkillGuard (`SK001`–`SK010`) checks instructions, skill manifests and bundled scripts for unsafe execution, data collection, outbound transfers, control bypasses and trust changes. Include `name`, `description` and an explicit capability boundary such as `allowed-tools` in `SKILL.md` frontmatter.

```sh
borea hook install --profile agent
borea hook install --target claude,cursor,agents --dir ./service
borea scan . --format agent --compliance soc2
```

Installation adds a Claude Code `PreToolUse` hook, a Cursor project rule, and a managed block in `AGENTS.md` and any existing `CLAUDE.md`. It adds a pre-commit hook when the target directory is a Git worktree. Reinstalling does not duplicate the managed entries or remove existing user hooks. Install `borea` on the `PATH` used by your agent and Git.

`borea hook check` reads Claude Code's JSON input from stdin. It scans proposed writes and edits in memory. For selected deployment commands it checks literal references to local configuration files. The default hook and `--profile agent` also check explicit packages in `npm install`, `npx`, `pip install` and `uvx` for missing version pins or suspicious names. Pin a verified exact version or use a checked lockfile. The hook never runs the command or expands shell expressions. On a block it exits **2** and writes repair JSON to stderr.

| Rule | Checks for |
| --- | --- |
| `MG015` | ANSI and OSC sequences that can change how MCP metadata appears in a terminal |
| `MG016` | Encoded instructions in MCP descriptions and prompts |
| `MG017` | Confusable MCP server or tool names |
| `LG015` | Hidden or explicit instructions that try to override agent policy in repository docs |
| `LG016` | Markdown image links or directives that can send private context to another host |
| `LG017` | Terminal escapes or encoded directives in prompts and agent rules |

Use `--format agent` for a compact report with locations, active rule IDs, severities, controls, and catalog-based fixes. It omits source snippets and messages derived from source values. `autofixable` means Borea has a fixer for the rule; the fixer still checks the file and policy before making changes.

## Compliance evidence

```sh
borea rules --engine GHALint --compliance soc2 --json
borea scan . --compliance soc2,iso27001 --format sarif
borea scan . --compliance all --format html > evidence.html
borea scan . --profile agent --compliance owasp-llm,mitre-atlas,avid --format avid > findings.avid.json
```

Choose `soc2`, `iso27001`, `hipaa`, `pci`, `owasp-llm`, `mitre-atlas`, `avid`, a comma-separated list, or `all`. The HTML report includes timestamped evidence, the checked engines for each control, and separate active and waived counts. PASS means no active findings for that control in the checked scope. These mappings support an audit; they do not attest to compliance or cover controls that Borea did not check. The AVID-style JSON report includes findings and their mapped OWASP LLM Top 10 (2025), MITRE ATLAS, AVID and CWE tags.

## Governance sync

```sh
borea push . --url https://governance.borean.dev --repo example/service --fail-on high
borea scan . --push https://governance.borean.dev --repo example/service --format json
borea policy pull --url https://governance.borean.dev --output .borea.toml
```

Set `BOREA_GOV_TOKEN` in the environment or pass `--token env:MY_TOKEN`. A push sends findings and scan metadata, not source frames or patches, to `/api/scans`. The `push` command prints the server response and then applies the local threshold. `scan --push` can infer the repository from `GITHUB_REPOSITORY` or the Git origin.

Pin the policy verification key separately from the bearer token with `borea policy pull --url https://governance.borean.dev --trust-key env:POLICY_KEY` or set `BOREA_POLICY_TRUST_KEY`. The server must send `X-Borea-Policy-Signature` containing a hex HMAC-SHA256 (optionally prefixed `sha256=`) over the exact response bytes or the exact UTF-8 TOML payload. A missing or mismatched signature exits 1 without replacing the policy. Without a pinned key, only the JSON envelope shape and TOML are validated.

## Policy and baselines

Borea reads `.borea.toml` or `.borea.json` from the working directory. Use `--config <path>` to select another file. For example:

```toml
fail_on = "high"
exclude_engines = ["CronLint"]
disable_rules = ["NG005"]
ignore_paths = ["generated/**", "vendor/**"]
baseline = ".borea-baseline.json"

[severity_overrides]
"GHALint/GA001" = "medium"
```

Set `only` to a list of engines if you want an allowlist. Qualifying rules with `Engine/ID` prevents a policy from affecting a different engine that uses the same ID.

Use `borea baseline .` to record existing findings without hiding new ones. Commit the resulting `.borea-baseline.json` alongside your policy. Borea discovers it automatically; `--baseline <path>` selects another file and `--no-baseline` reports existing findings again. Baseline IDs use the file path and the trimmed source line, not the line number. Review changes when refreshing a baseline.

To document a local exception, add a comment on the finding line or immediately above it:

```yaml
# borea-ignore: GA001 -- Internal runner exception approved by security [expires=2027-03-01]
```

List multiple IDs separated by commas. Use the comment syntax for the file (`#`, `//`, `--`, `/* ... */` or `<!-- ... -->`). An expired waiver leaves the original finding active and adds a medium `BOREA_EXPIRED_WAIVER` diagnostic.

## Autofix

Run `borea fix . --dry-run` to review proposed edits. Then run `borea fix .` to apply them, or `borea scan . --fix` to apply them and report what remains. Borea does not automatically decide who should have access to a service, which IAM permissions to remove, or when to run a blocking database migration. Engine suggestions that require those decisions remain advice. SRI patches require trusted asset bytes supplied by the host; scans and fixes do not download dependencies.

Use `--format json` or `--format agent` for fix IDs, original SHA-256, edit ranges and verification status. Borea rejects overlapping edits, rescans proposed content and rechecks the file hash before replacement. Only `verified` changes are applied. `needs-review` and `failed` proposals leave the file unchanged.

## Engines

| Area | Engines |
| --- | --- |
| Cloud | **SGBrake** (security groups), **S3Guard** (buckets and policies), **IAMLeast** (IAM), **PlanBrake** (Terraform plans) |
| Kubernetes | **KubeGate** (workloads and Dockerfiles), **RBACLint** (roles and bindings), **NetPolSim** (network policy) |
| CI and schedules | **GHALint** (GitHub Actions), **CronLint** (cron, Actions schedules, Kubernetes CronJobs and timers) |
| Database | **DDLWatch** (migration locks and timing), **PGSec** (PostgreSQL auth, roles and RLS) |
| AI and MCP | **SkillGuard** (skills and instructions), **MCPGuard** (server manifests and tool data), **LLMGate** (prompts, agents and tools) |
| Application security | **NginxSec**, **WebhookSec**, **CSPForge**, **CORSGate**, **JWTLint**, **OAuthLint**, **EnvGuard** |
| Supply chain | **SRIHash** (HTML assets), **SBOMVuln** (SBOMs and the bundled advisory data), **LicGuard** (dependency licenses) |
| Certificates and DNS | **CertLint** (PEM certificates, CSRs and key material), **DMARCLint** (SPF, DKIM and DMARC) |
| Contracts | **SpecDiff** (OpenAPI), **ProtoDiff** (Protobuf) |

Checks use the files and bytes provided. They do not execute migrations, run deployment plans, resolve all infrastructure variables or prove deployed permissions. The live check only uses public network addresses and does not follow redirects. It does not fetch subresource scripts or styles.

## GitHub Actions

Run `borea init --pr` from a clean repository root to create a local setup commit and print the push and PR commands. It never publishes automatically. `borea init --ci` writes the same files without branching. The generated workflow uses full commit pins. PR comments show the Trust-Change Review, coverage, base comparison when available, and verification of proposed fixes.

GHALint recognizes JSON and YAML `.github/workflows/actions.lock` files. An exact `uses` ref must be enrolled for that workflow and backed by a full commit. Job-level reusable workflow references still require explicit commit pins.

```yaml
name: Borea
on: [pull_request]
permissions:
  contents: read
  pull-requests: write
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          fetch-depth: 0
      - uses: borean-dev/borea@v2
        id: borea
        with:
          path: .
          profile: fast
          changed-only: 'true'
          comment-pr: 'true'
          upload-sarif: 'true'
```

`changed-only: 'true'` uses the PR base commit, or `HEAD^` outside a PR; a ref can also be supplied. Other inputs include `profile`, `fail-on`, `only`, `exclude`, `baseline` and `config`. To send reports to governance, set `governance-url` and supply `governance-token` from a GitHub Actions secret. The Action writes annotations and a job summary, and exposes `findings-count` and `sarif-file` before applying the threshold. Posting comments skips fork PRs; remove `pull-requests: write` when comments are off. SARIF upload requires code scanning and `security-events: write`; remove that permission if upload is off.

## Pre-commit

Install Borea on `PATH`, then add this entry to `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/borean-dev/borea
    rev: v2
    hooks:
      - id: borea-scan
        args: [--fail-on, high]
```

Run `pre-commit install`. The hook scans the whole working tree. Add a directory to `args` to narrow it.

## MCP and the portable core

Configure your MCP client to launch `borea mcp` from the repository it may read:

```json
{
  "mcpServers": {
    "borea": { "command": "borea", "args": ["mcp"] }
  }
}
```

The server provides `borea_scan_path`, `borea_scan_content`, `borea_fix_content`, `borea_explain_rule`, `borea_list_rules`, `borea_diff_specs`, `borea_check_domain` and `borea_mcp_lock_verify`. Content fixes return a patch and do not write files. Path scanning and MCP lock verification are confined to the server's working directory.

```sh
borea mcp-lock generate
borea mcp-lock verify
```

Generation discovers `.mcp.json`, `mcp*.json`, and `claude_desktop_config.json`. You can also pass paths, including explicitly named manifests. Review and commit `.borea-mcp-lock.json`. Verify reports added, removed, or modified manifests, servers, and tools and exits **2** if the lock cannot be verified. It compares local manifest data, not live MCP servers.

To check what a server advertises at runtime:

```sh
borea mcp-probe --stdio 'node ./trusted-mcp.mjs' --timeout 5000
borea mcp-probe --url https://mcp.example.com/mcp --lock .borea-mcp-lock.json --format avid
```

The probe initializes the server and lists tools without invoking them. Use `--stdio` only for a command you trust to run locally. Use `--allow-local` for loopback HTTP or to permit private HTTPS endpoints; the probe does not follow redirects. `--lock` compares live tool definitions with a reviewed SHA-256 inventory under the server's advertised name. Added, changed and removed tools report critical `MG007` findings.

The package export is the same portable core used by the CLI. Browser and extension hosts can import `scanContent`, `fixContent`, `diffSpecs`, `listRules`, `explainRule`, `formatReport`, `profiles`, `complianceFrameworks`, `complianceForRule` and `summarizeCompliance` from `@borean/cli`, or load `dist/core.js` as an ES module. The host supplies file content and handles any filesystem or network access.

## Public benchmark

```sh
borea bench --format markdown
borea bench --buffs --format json --output bench/latest-results.json
```

The [published run](bench/latest-results.json) covers 106 vulnerable and 106 hardened cases across all 28 engines, plus 100 Buffs cases with disguised skill instructions, encoded MCP text, YAML aliases, SQL comments and other format changes. `--buffs` reports separate and combined precision, recall, evasion rate, false positive rate and timing. Each vulnerable case must report its declared rule IDs; any active finding from the designated engine on a hardened case counts as a false positive. The runner calls the portable scanner or contract diff and never executes the fixtures. It uses a fixed audit date for date-sensitive checks. Wall-clock timings vary by machine.

## Build and test

Use Bun to build the browser, CLI and Action bundles. The CLI and Action run on Node after building.

To package the built CLI for the MCP registry, run `sh scripts/package-mcpb.sh` with `zip` and `sha256sum` installed. Use the resulting `dist/borea-<version>.mcpb` and its printed SHA-256 together for the release.

```sh
bun run build
bun test
node dist/cli.js scan .
```
