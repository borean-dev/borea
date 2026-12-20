# Borea DevSecOps

Borea checks repository files before a change ships. It reports the file, line, severity, rule and suggested fix. Local scans do not upload source or require an account. The package has no runtime npm dependencies.

```sh
brew install borean-dev/tap/borea
# Or, with Node 22.18 or later:
npm install -g @borean/cli

borea scan .
borea scan infra migrations --only SGBrake,DDLWatch --fail-on medium
borea scan . --format sarif --fail-on none > borea.sarif
```

## Commands

| Command | What it does |
| --- | --- |
| `borea scan [paths...]` | Scan files or directories, defaulting to the current directory. |
| `borea fix [paths...]` | Apply safe edits. `--dry-run` prints a unified diff without writing. |
| `borea diff old.yaml new.yaml` | Compare OpenAPI 3.0/3.1 (JSON or YAML) or compare two `.proto` files. |
| `borea init` | Inspect the repository and create `.borea.toml` without overwriting an existing file. |
| `borea baseline [paths...]` | Save active finding fingerprints. Use `--output` to choose the file. |
| `borea rules --engine GHALint --severity high` | List rule descriptions. Add `--json` for structured output. |
| `borea explain GHALint/GA001` | Show the rule, why it matters and how to fix it. Qualify rule IDs shared by two engines. |
| `borea check example.com` | Check public SPF, DMARC, MTA-STS, TLS, HTTP headers and external HTML asset integrity. |
| `borea mcp` | Serve all seven Borea MCP tools over standard input and output. |

Use `--only` or `--exclude` with comma-separated engine names. `--changed-only` checks the working tree against `HEAD`; put an explicit ref after the flag to check against a different base. Git-ignored files, generated directories and symlinks are skipped during traversal. You can pass a regular file directly to check it even when Git ignores it.

Reports are `text`, `json`, `sarif`, `markdown`, `html`, `junit` or `github`. `--no-color` disables terminal color and `--quiet` hides normal output. The exit codes are **0** for pass, **1** for invalid input or an operational error, and **2** when active findings reach `--fail-on`. The default threshold is `high`. Use `none` to report findings without failing on severity.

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

## Engines

| Area | Engines |
| --- | --- |
| Cloud | **SGBrake** (security groups), **S3Guard** (buckets and policies), **IAMLeast** (IAM), **PlanBrake** (Terraform plans) |
| Kubernetes | **KubeGate** (workloads and Dockerfiles), **RBACLint** (roles and bindings), **NetPolSim** (network policy) |
| CI and schedules | **GHALint** (GitHub Actions), **CronLint** (cron, Actions schedules, Kubernetes CronJobs and timers) |
| Database | **DDLWatch** (migration locks and timing), **PGSec** (PostgreSQL auth, roles and RLS) |
| AI and MCP | **MCPGuard** (server manifests and tool data), **LLMGate** (prompts, agents and tools) |
| Application security | **NginxSec**, **WebhookSec**, **CSPForge**, **CORSGate**, **JWTLint**, **OAuthLint**, **EnvGuard** |
| Supply chain | **SRIHash** (HTML assets), **SBOMVuln** (SBOMs and the bundled advisory data), **LicGuard** (dependency licenses) |
| Certificates and DNS | **CertLint** (PEM certificates, CSRs and key material), **DMARCLint** (SPF, DKIM and DMARC) |
| Contracts | **SpecDiff** (OpenAPI), **ProtoDiff** (Protobuf) |

Checks use the files and bytes provided. They do not execute migrations, run deployment plans, resolve all infrastructure variables or prove deployed permissions. The live check only uses public network addresses and does not follow redirects. It does not fetch subresource scripts or styles.

## GitHub Actions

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
          fail-on: high
          changed-only: 'true'
          comment-pr: 'true'
          upload-sarif: 'true'
```

`changed-only: 'true'` uses the PR base commit, or `HEAD^` outside a PR; a ref can also be supplied. Other inputs are `only`, `exclude`, `baseline` and `config`. The Action writes annotations and a job summary, and exposes `findings-count` and `sarif-file` before applying the threshold. Posting comments skips fork PRs; remove `pull-requests: write` when comments are off. SARIF upload requires code scanning and `security-events: write`; remove that permission if upload is off.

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

The server provides `borea_scan_path`, `borea_scan_content`, `borea_fix_content`, `borea_explain_rule`, `borea_list_rules`, `borea_diff_specs` and `borea_check_domain`. Content fixes return a patch and do not write files. Path scanning is confined to the server's working directory.

The package export is the same pure TypeScript core used by the CLI. Browser and extension hosts can import `scanContent`, `fixContent`, `diffSpecs`, `listRules`, `explainRule` and `formatReport` from `@borean/cli`, or load `dist/core.js` as an ES module. The host supplies file content and handles any filesystem or network access.

## Build and test

Use Bun to build the browser, CLI and Action bundles. The CLI and Action run on Node after building.

```sh
bun run build
bun test
node dist/cli.js scan .
```
