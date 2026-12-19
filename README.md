# Borea

Catch a database replacement before Terraform deletes the old instance. Borea scans repository files for risky changes and reports the file, line, rule, severity and a suggested fix. Scans run locally without an account or runtime npm dependencies.

```sh
npx @borean/cli scan .
npx @borean/cli scan infra --only SGBrake,IAMLeast --fail-on critical
npx @borean/cli scan . --format sarif --fail-on none > borea.sarif
```

Use Node 22.18 or later. From a checkout, run `bun run src/cli.ts scan .` or `node src/cli.ts scan .`.

## Command

`borea scan [path]` accepts a file or directory. The default is the current directory. Borea skips `.git`, `node_modules`, `dist`, `build`, `.next` and symbolic links during traversal. Report paths are relative to the working directory.

| Option | Behavior |
| --- | --- |
| `--format` | `text` (default), `json`, `sarif`, `markdown` or `pr-comment` |
| `--only` | Comma-separated engine names, case insensitive |
| `--fail-on` | `critical`, `high` (default), `medium`, `low` or `none`. All findings stay in the report. |
| `--quiet` | Skip report output. Errors still go to stderr. |

Exit status **0** means nothing reached the threshold, **2** means at least one finding reached it, and **1** means an invalid command or scan error. `--fail-on none` keeps scan errors visible.

## Checks

| Files | Engine and checks |
| --- | --- |
| `.github/workflows/*.yml`, `.yaml` | GHALint: mutable action references, untrusted checkout under `pull_request_target`, shell interpolation and `write-all` |
| `*.tf` | SGBrake: public SSH, RDP and database ingress. S3Guard: public ACLs and policy grants. IAMLeast: administrator actions and role passing. |
| `*tfplan*.json` | PlanBrake: delete-before-create on stateful resources and five or more direct deletes. Reports omit resource values and addresses. |
| Kubernetes YAML | KubeGate: privileged workloads, host namespaces and explicit root settings. RBACLint: wildcard verbs or resources and cluster-admin bindings. NetworkPolicy documents do not grant RBAC rights and are skipped. |
| `*.sql` | DDLWatch: blocking index builds and unbounded lock waits for column type and NOT NULL changes |
| `mcp.json`, `*claude_desktop_config*.json`, `*tools*.json` | MCPGuard: hidden instructions, invisible Unicode, private data parameters and unpinned package runners |
| `nginx*.conf` | NginxSec: alias traversal, version disclosure, old TLS protocols and missing HSTS on TLS servers (`NG015`) |
| `*cron*` | CronLint: local 02:00 schedules, impossible February dates and possible overlap every minute |
| `*.pem`, `*.crt` | CertLint: private key blocks, expired PEM certificates, short RSA keys and weak signature hashes |
| `.env.example`, `.env.template` | EnvGuard: credential patterns in examples |

Borea checks literal patterns. It does not resolve Terraform variables, expand YAML anchors, run migrations or evaluate effective cloud permissions. Cron checks flag possible skips and overlaps without predicting local clock changes or job duration. Certificate checks do not verify trust chains. Review the suggested change before applying it.

CronLint errors map to high and warnings to medium. EnvGuard credential errors map to critical. SARIF uses `Tool/ruleId` because CronLint and CertLint share rule numbers.

## GitHub Actions

```yaml
name: Borea
on: [pull_request]
permissions:
  contents: read
  pull-requests: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - uses: borean-dev/borea@v1
        id: borea
        with:
          path: .
          fail-on: high
          comment-pr: 'true'
```

Set `only: GHALint,PlanBrake` to narrow the scan. The Action writes a job summary and exposes `steps.borea.outputs.findings-count` and `steps.borea.outputs.sarif-file` before applying the threshold. Use `if: always()` on a later upload step to keep the report after a failure. Comments are off by default and skipped for forks. Remove `pull-requests: write` if you do not post comments.

## Pre-commit

Add this entry under `repos` in `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/borean-dev/borea
    rev: v1
    hooks:
      - id: borea-scan
        args: [--fail-on, high]
```

Run `pre-commit install` and `pre-commit run borea-scan --all-files`. The hook scans the whole working tree, including untracked files. To limit it to one directory, use `args: [infra, --fail-on, high]`.

## Run the samples

```sh
bun test
bun run build
bun run src/cli.ts scan test/fixtures
```

The last command exits 2 because the fixtures include unsafe examples. Use `test/fixtures/good` for a clean scan. The build writes the Node executable to `dist/cli.js`.
