import { secretCandidate } from './adapters/secret.ts'
import type { EngineName } from './engines.ts'

export interface Route { engine: EngineName; kind: string }
export const portablePath = (file: string): string => file.replaceAll('\\', '/').replace(/^(?:\.\/)+/, '')

// Keep routing cheap: the adapters validate the actual YAML and SQL.
const yamlKey = String.raw`(?:^[ \t]*|[{},][ \t]*)["']?`
const yamlKind = new RegExp(`${yamlKey}(?:-[ \\t]+["']?)?kind["']?[ \\t]*:[ \\t]*["']?([\\w-]+)(?=[\\s"'#,}]|$)`, 'gm')
const yamlApi = new RegExp(`${yamlKey}apiVersion["']?[ \\t]*:`, 'm')
const yamlJobs = new RegExp(`${yamlKey}jobs["']?[ \\t]*:`, 'm')
const yamlOn = new RegExp(`${yamlKey}on["']?[ \\t]*:`, 'm')
const ddlSql = /\b(?:CREATE\s+(?:UNIQUE\s+)?INDEX|ALTER\s+TABLE|DROP\s+|TRUNCATE\b|VACUUM\b|CLUSTER\b|LOCK\s+TABLE)/i
const pgSql = /\b(?:(?:CREATE|ALTER)\s+ROLE|GRANT\s+|ROW\s+LEVEL\s+SECURITY|SECURITY\s+DEFINER|ALTER\s+SYSTEM)/i
const sqlComment = /\/\*[\s\S]*?\*\/|--[^\r\n]*/g

/** These checks route files only. Policy and parsing remain the engines' responsibility. */
export function classifyFile(file: string, content: string, { direct = false } = {}): Route[] {
  const path = portablePath(file).toLowerCase()
  const name = path.slice(path.lastIndexOf('/') + 1)
  const yaml = /\.ya?ml$/.test(name)
  const json = name.endsWith('.json')
  const tf = name.endsWith('.tf')
  const sql = name.endsWith('.sql')
  const code = /\.(?:[cm]?[jt]sx?|py|go)$/.test(name)
  const conf = name.endsWith('.conf')
  const headers = name === '_headers' || name.endsWith('.headers')
  const workflows = /(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/.test(path)
  const workflow = workflows || yaml && yamlOn.test(content) && yamlJobs.test(content)
  const kubernetes = yaml && yamlApi.test(content)
  const kinds = kubernetes ? Array.from(content.matchAll(yamlKind), match => match[1]) : []
  const workload = kinds.some(kind => /^(?:Pod|Deployment|StatefulSet|DaemonSet|Job|CronJob|ReplicaSet)$/.test(kind))
  const cronjob = kinds.includes('CronJob')
  const nginx = /^nginx.*\.conf$|\.nginx$/.test(name) || (conf && /\bserver\s*\{/.test(content) && /\b(?:listen|location|proxy_pass)\s+/.test(content))
  const toolsJson = json && /"tools"\s*:/.test(content) && /"inputSchema"\s*:/.test(content)
  const mcpConfig = json && /"mcpServers"\s*:/.test(content)
  const lockfile = /^(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml|cargo\.lock|go\.sum|poetry\.lock|requirements\.txt|composer\.lock|gemfile\.lock)$/.test(name)
  const results: Route[] = []
  const add = (engine: EngineName, kind: string) => results.push({ engine, kind })

  // Embedded state may look like a standalone policy, token or config. Only dispatch
  // a plan to engines that never quote its values, including in diagnostics.
  if (json && /"resource_changes"\s*:/.test(content) && /"(?:terraform_version|format_version|after_unknown|after_sensitive)"\s*:/.test(content)) {
    add('PlanBrake', 'plan')
    if (secretCandidate(path, content)) add('SecretGuard', 'text')
    return results
  }
  if (workflow) add('GHALint', 'workflow')
  if ((tf && /\baws_(?:(?:default_)?security_group(?:_rule)?|vpc_security_group_(?:ingress|egress)_rule)\b/.test(content)) ||
      ((json || yaml) && /AWS::EC2::SecurityGroup(?:Ingress|Egress)?\b/.test(content))) add('SGBrake', tf ? 'terraform' : json ? 'cfn-json' : 'cfn-yaml')
  if ((tf && /\baws_s3_bucket(?:\b|_)/.test(content)) || ((json || yaml) && /AWS::S3::Bucket(?:Policy)?\b/.test(content))) {
    add('S3Guard', tf ? 'terraform' : json ? 'cfn-json' : 'cfn-yaml')
  } else if (json && /"s3:/.test(content)) add('S3Guard', 's3-policy')
  if (json && /"Statement"\s*:/.test(content) && /"Effect"\s*:/.test(content)) add('IAMLeast', 'iam-json')
  else if (tf && /\b(?:aws_iam_(?:(?:role_|user_|group_)?policy|policy_document)|iam_policy_document)\b/.test(content)) add('IAMLeast', 'terraform')
  if (/^dockerfile|\.dockerfile$/.test(name)) add('KubeGate', 'dockerfile')
  else if (workload) add('KubeGate', 'kube')
  else if ((kubernetes || json && yamlApi.test(content)) && content.includes('kyverno.io/')) add('KubeGate', 'kyverno')
  if (kinds.some(kind => /^(?:(?:Cluster)?Role(?:Binding)?|ServiceAccount)$/.test(kind))) add('RBACLint', 'rbac')
  if (kinds.includes('NetworkPolicy')) add('NetPolSim', 'netpol')
  const sqlWithoutComments = sql && (content.includes('/*') || content.includes('--')) ? content.replace(sqlComment, ' ') : content
  if (sql && (ddlSql.test(content) || ddlSql.test(sqlWithoutComments))) add('DDLWatch', 'ddl')
  if (/^pg_hba.*\.conf$/.test(name)) add('PGSec', 'pg-hba')
  else if (/^postgresql.*\.conf$/.test(name)) add('PGSec', 'pg-config')
  else if (sql && (pgSql.test(content) || pgSql.test(sqlWithoutComments))) add('PGSec', 'pg-sql')
  const mcpFilename = /^(?:\.?mcp.*|claude_desktop_config(?:\.[^.]+)?)\.json$/.test(name)
  if (mcpConfig || toolsJson || mcpFilename) add('MCPGuard', 'mcp')
  const linkedIndex = /\.(?:txt|md)$/.test(name) && /^#[ \t]+\S/m.test(content) &&
    /^>[ \t]+\S/m.test(content) && /^[-*][ \t]+\[[^\]\r\n]+\]\(https?:\/\/[^)\r\n]+\)/m.test(content)
  const instructions = /^(?:agents\.md|claude\.md|\.cursorrules)$/.test(name) ||
    /(?:^|\/)(?:\.cursor\/rules\/[^/]+\.mdc|\.github\/copilot-instructions\.md)$/.test(path)
  const skillBundle = /(?:^|\/)skills\//.test(path) &&
    (/\.(?:md|[cm]?[jt]sx?|py|sh|bash|zsh|fish|ps1|cmd|bat|rb|pl)$/.test(name) || content.startsWith('#!'))
  const skillManifest = json && (/(?:^|\.)skills?\.json$/.test(name) || name === 'package.json' &&
    (/"(?:agent[-_]?)?skills?"\s*:/i.test(content) || /["/](?:skill\.md["?#]|skills\/)/i.test(content)))
  const localeFile = /(?:^|\/)(?:i18n|locales?|translations?|messages)(?:\/|$)/.test(path)
  if (instructions || name === 'readme.md') add('LLMGate', 'agent-doc')
  else if ((direct || !localeFile) && (name.endsWith('.prompt') || (!linkedIndex && /(?:prompt|agent|llm)/.test(name) && /\.(?:json|ya?ml|txt|md)$/.test(name)) ||
      ((json || yaml) && (mcpConfig || mcpFilename || toolsJson || /(?:^|[\s{,])["']?(?:system_prompt|systemPrompt|mcpServers)["']?\s*:/m.test(content) ||
        (/^[ \t]*tools\s*:/m.test(content) && /^[ \t]*inputSchema\s*:/m.test(content)))))) add('LLMGate', 'llm')
  if (instructions || name === 'skill.md' || skillBundle || skillManifest) add('SkillGuard', 'skill')
  if (nginx) add('NginxSec', 'nginx')
  const testFile = /(?:^|\/)(?:tests?|__tests__|fixtures?|__fixtures__|testdata|specs?|e2e)(?:\/|$)|(?:[._-](?:test|spec)\.|^test_)|_test\.go$/.test(path)
  const uiComponent = /\.[jt]sx$/.test(name)
  const strongWebhook = /stripe-signature|x-hub-signature|webhook-signature|svix-signature|x-slack-signature|x-shopify-hmac|whsec_|createHmac|hmac\.new|hmac\.New/i.test(content)
  const webhookHandler = /\bwebhook\b/i.test(content) && (direct || (!uiComponent && /req(?:uest)?\.(?:headers|body|rawBody)|timingSafeEqual|compare_digest|(?:app|router)\.post\b|@app\.route|http\.HandleFunc|webhook[_-]?secret/i.test(content)))
  if ((direct || !testFile) && ((code && (strongWebhook || webhookHandler)) || /^webhook[-_.].*\.json$/.test(name))) add('WebhookSec', 'webhook')
  if (headers || name.endsWith('.csp') || name === 'vercel.json' || name === 'netlify.toml' || /^nginx.*\.conf$/.test(name) ||
      (/\.(?:conf|nginx|toml|txt)$/.test(name) && /^[ \t]*["']?Content-Security-Policy(?:-Report-Only)?["']?[ \t]*[:=]/im.test(content)) ||
      ((conf || name.endsWith('.nginx')) && /\badd_header\s+["']?Content-Security-Policy(?:-Report-Only)?(?:["']|\s)/i.test(content)) ||
      (json && /"Content-Security-Policy(?:-Report-Only)?"\s*:/i.test(content))) add('CSPForge', 'csp')
  if (name.endsWith('.cors') || ((headers || json || yaml || conf || code || /\.(?:nginx|toml|txt)$/.test(name)) && /Access-Control-Allow-Origin|\bcors\s*\(/i.test(content))) add('CORSGate', 'cors')
  if (name.endsWith('.jwt') || /\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\./.test(content)) add('JWTLint', 'jwt')
  else if (json && /"keys"\s*:/.test(content) && /"kty"\s*:/.test(content)) add('JWTLint', 'jwks')
  else if (/^jwt[-_.].*\.json$/.test(name) || /\bjwt\.verify\b|\bjsonwebtoken\b|\bjwksUri\b|\balgorithms[^\r\n]*\bnone\b/i.test(content)) add('JWTLint', 'jwt-config')
  if (name === 'authorization-url.txt' || name.endsWith('.oauth') || (json && (/"authorization_endpoint"\s*:/.test(content) || (/"redirect_uris"\s*:/.test(content) && /"(?:client_id|grant_types)"\s*:/.test(content))))) add('OAuthLint', 'oauth')
  if (/\.html?$/.test(name) && /<(?:script\b[^>]*\bsrc|link\b[^>]*\bhref)\s*=\s*["']https?:\/\//i.test(content)) add('SRIHash', 'html')
  if (json && /"bomFormat"\s*:\s*"CycloneDX"|"spdxVersion"\s*:/.test(content)) add('SBOMVuln', 'sbom')
  if (lockfile) add('LicGuard', 'lock')
  if ((direct || !testFile) && (/\.(?:pem|crt|cer|csr)$/.test(name) || /-----BEGIN (?:CERTIFICATE(?: REQUEST)?|[A-Z ]*PRIVATE KEY)-----/.test(content))) add('CertLint', 'pem')
  if (cronjob) add('CronLint', 'cronjob')
  else if (workflows && /^[ \t]*schedule\s*:/m.test(content)) add('CronLint', 'workflow-cron')
  else if (name.endsWith('.timer')) add('CronLint', 'timer')
  else if (/^crontab|\.cron$/.test(name) || (/cron/.test(name) && !code && /^[ \t]*(?:@\w+|[\d*/,-]+[ \t]+[\d*/,-]+[ \t]+\S+[ \t]+\S+[ \t]+\S+)[ \t]+\S/m.test(content))) add('CronLint', 'cron')
  if (/^\.env(?:\.|$)/.test(name) || (name.startsWith('.env') && /^[ \t]*(?:export[ \t]+)?[A-Za-z_]\w*[ \t]*=/m.test(content))) add('EnvGuard', 'dotenv')
  else if (/^(?:docker-)?compose.*\.ya?ml$/.test(name)) add('EnvGuard', 'compose')
  else if (kubernetes && (/^[ \t]*env[ \t]*:/m.test(content) || kinds.includes('ConfigMap'))) add('EnvGuard', 'kube-env')
  if (/\.zone$|dns.*\.txt$/.test(name) || (name.endsWith('.txt') && /v=(?:spf1|DMARC1|DKIM1)\b/i.test(content))) add('DMARCLint', 'dns')
  if ((json && /"openapi"\s*:\s*"3\.[01](?:\.|["-])/.test(content)) || (yaml && /^openapi\s*:\s*["']?3\.[01](?:\.|\s|$)/m.test(content))) add('SpecDiff', 'openapi')
  if (name.endsWith('.proto')) add('ProtoDiff', 'proto')
  if (secretCandidate(path, content)) add('SecretGuard', 'text')
  return results
}
