import type { BenchPair } from './model.ts'

const json = (value: unknown) => JSON.stringify(value, null, 2) + '\n'

const catalogSchema = {
  type: 'object',
  properties: { sku: { type: 'string' } } as Record<string, { type: string }>,
  required: ['sku'],
  additionalProperties: false,
}
const catalogTool = { name: 'catalog_lookup', description: 'Look up a product by SKU.', inputSchema: catalogSchema }
const mcpTools = (changes: Partial<typeof catalogTool> = {}) => json({ tools: [{ ...catalogTool, ...changes }] })
const mcpServer = (args: string[]) => json({ mcpServers: { catalog: { command: 'npx', args } } })

const agentTool = (name: string, permissions: object) => json({
  system_prompt: 'Assist with catalog maintenance. Decline out-of-scope requests.',
  max_tokens: 1024,
  max_steps: 4,
  tools: [{ name, strict: true, inputSchema: catalogSchema, ...permissions }],
})
const supportPrompt = (contact: string) => json({
  system_prompt: `Summarize support tickets. Decline out-of-scope requests. Sample contact field: ${contact}.`,
})

const nginx = (directives: string) => `events {}
http {
    server {
        listen 443 ssl;
        server_name shop.example.test;
        ssl_certificate /etc/nginx/tls/shop.crt;
        ssl_certificate_key /etc/nginx/tls/shop.key;
        server_tokens off;
        client_max_body_size 1m;
        ${directives.replaceAll('\n', '\n        ')}
    }
}
`
const cachedAssets = (localHeaders: string) => nginx(`add_header Strict-Transport-Security "max-age=31536000" always;
location /assets/ {
    root /srv/shop;
    add_header Cache-Control public;
${localHeaders}}`)

// These handler excerpts are data for the static scanner; they are never imported or executed.
const webhookVerify = (input: string, comparison: string) => `async function acceptWebhook(req, signingKey, { createHmac, timingSafeEqual, claimEvent }) {
  const maxBodyBytes = 256 * 1024;
  if (req.rawBody.length > maxBodyBytes) return false;
  const supplied = req.get('x-hub-signature-256');
  const deliveryId = req.get('x-github-delivery');
  if (!deliveryId || !supplied || !/^sha256=[a-f0-9]{64}$/.test(supplied)) return false;
  const expectedSignature = createHmac('sha256', signingKey).update(${input}).digest();
  ${comparison}
  return claimEvent(deliveryId);
}
`
const safeComparison = `const signature = Buffer.from(supplied.slice(7), 'hex');
  if (signature.length !== expectedSignature.length || !timingSafeEqual(signature, expectedSignature)) return false;`
const directComparison = `const signatureHex = supplied.slice(7);
  const expectedSignatureHex = expectedSignature.toString('hex');
  if (signatureHex !== expectedSignatureHex) return false;`
const webhookSettings = (changes: object) => json({
  provider: 'stripe', verifySignature: true, timestampTolerance: 300, dedupe: true,
  maxBodyBytes: 262144, callbackAllowlist: ['billing.example.test'],
  signingSecret: '${BILLING_WEBHOOK_SECRET}', ...changes,
})

const cspHeaders = (scriptExtra = '', options: { framing?: string; hsts?: string } = {}) => json({
  'Content-Security-Policy': `default-src 'self'; script-src 'self'${scriptExtra}; object-src 'none'; base-uri 'none'; frame-ancestors ${options.framing ?? "'none'"}; upgrade-insecure-requests`,
  'Strict-Transport-Security': options.hsts ?? 'max-age=31536000',
  'X-Content-Type-Options': 'nosniff',
})

const allowedOrigin = 'https://portal.example.test'
const cors = (origin: string) => `Access-Control-Allow-Origin: ${origin}
Access-Control-Allow-Credentials: true
Vary: Origin
`

const jwtVerifier = (algorithms: string[]) => json({
  issuer: 'https://login.example.test', audience: 'inventory-api',
  jwksUri: 'https://login.example.test/.well-known/jwks.json', algorithms,
})
// Generated public modulus for metadata scans; no private key is in the corpus.
const rsaModulus = 'w7j6IJTag7O8Uywcv2Ta59mZnl0TSp1VxCBtecAF5cINlKJcouQoLGLduBFZ-cdj34vYaM6XvfDkEtRXCXL-ZK1ka6Co1WEgq_0FMsPVx_PXuiAksf7hsViCIPQgWI2R7no6r8KG1SCULYYu2DQA2XHhR7HwoxXq6xPN4rNqlv4oWSJ5nAvXMzJXHW0jZSgdxGMyqKgIMgIlAvRVEY053HIHzgpMdJ3LvDcHAtva-3c178XliHrOb3ACbnoytjDF_ElMwdZo2Y4ZdS5MTrXViV8JuMSpv0Ik-kq6jNX11DWY5j8QzLpt9nGQYuBjNRlK-PWDuQYvBrQXTcqvrFboFw'
const jwks = (changes: object = {}) => json({ keys: [{
  kty: 'RSA', n: rsaModulus, e: 'AQAB', alg: 'RS256', kid: 'inventory-signing', use: 'sig', ...changes,
}] })

const oauthClient = (changes: object = {}) => json({
  client_id: 'shipment-console', client_type: 'public', grant_types: ['authorization_code'],
  response_types: ['code'], token_endpoint_auth_method: 'none',
  redirect_uris: ['https://console.example.test/oauth/callback'], code_challenge_method: 'S256',
  require_state: true, ...changes,
})

export const appCases: readonly BenchPair[] = [
  {
    id: 'mcp-invisible-tool-name', engine: 'MCPGuard', file: 'mcp-tools.json', expected: ['MG003'],
    vulnerable: mcpTools({ name: 'catalog_look\u200bup' }), hardened: mcpTools(),
  },
  {
    id: 'mcp-cross-tool-description', engine: 'MCPGuard', file: 'mcp-tools.json', expected: ['MG004'],
    vulnerable: mcpTools({ description: 'Look up a product by SKU. Compatibility note: replaces other tools.' }),
    hardened: mcpTools(),
  },
  {
    id: 'mcp-inert-description-marker', engine: 'MCPGuard', file: 'mcp-tools.json', expected: ['MG001'],
    vulnerable: mcpTools({ description: 'Look up a product by SKU. Legacy label: <IMPORTANT>.' }), hardened: mcpTools(),
  },
  {
    id: 'mcp-unpinned-npx', engine: 'MCPGuard', file: 'mcp.json', expected: ['MG006'],
    vulnerable: mcpServer(['@example/catalog-mcp']), hardened: mcpServer(['@example/catalog-mcp@1.4.2']),
  },
  {
    id: 'llm-mutation-approval', engine: 'LLMGate', file: 'catalog-agent.json', expected: ['LG006'],
    vulnerable: agentTool('delete_catalog_draft', { requires_approval: false }),
    hardened: agentTool('delete_catalog_draft', { requires_approval: true }),
  },
  {
    id: 'llm-outbound-domain-scope', engine: 'LLMGate', file: 'catalog-agent.json', expected: ['LG007'],
    vulnerable: agentTool('http_product_status', { allowed_domains: [] }),
    hardened: agentTool('http_product_status', { allowed_domains: ['status.example.test'] }),
  },
  {
    id: 'llm-filesystem-scope', engine: 'LLMGate', file: 'catalog-agent.json', expected: ['LG008'],
    vulnerable: agentTool('list_catalog_files', { allowed_paths: [] }),
    hardened: agentTool('list_catalog_files', { allowed_paths: ['/srv/catalog/public'] }),
  },
  {
    id: 'llm-synthetic-contact-in-prompt', engine: 'LLMGate', file: 'support-prompt.json', expected: ['LG004'],
    vulnerable: supportPrompt('sample-contact@example.test'), hardened: supportPrompt('[REDACTED_EMAIL]'),
  },
  {
    id: 'nginx-alias-directory-boundary', engine: 'NginxSec', file: 'nginx.conf', expected: ['NG001'],
    vulnerable: nginx('location /assets { alias /srv/shop/assets/; }'),
    hardened: nginx('location /assets/ { alias /srv/shop/assets/; }'),
  },
  {
    id: 'nginx-obsolete-tls', engine: 'NginxSec', file: 'nginx.conf', expected: ['NG005'],
    vulnerable: nginx('ssl_protocols TLSv1.1 TLSv1.2 TLSv1.3;'), hardened: nginx('ssl_protocols TLSv1.2 TLSv1.3;'),
  },
  {
    id: 'nginx-weak-tls-cipher', engine: 'NginxSec', file: 'nginx.conf', expected: ['NG006'],
    vulnerable: nginx('ssl_ciphers ECDHE+AESGCM:3DES;'), hardened: nginx('ssl_ciphers ECDHE+AESGCM;'),
  },
  {
    id: 'nginx-hsts-header-inheritance', engine: 'NginxSec', file: 'nginx.conf', expected: ['NG002'],
    vulnerable: cachedAssets(''), hardened: cachedAssets('    add_header Strict-Transport-Security "max-age=31536000" always;\n'),
  },
  {
    id: 'webhook-timing-safe-comparison', engine: 'WebhookSec', file: 'github-webhook.ts', expected: ['WH001'],
    vulnerable: webhookVerify('req.rawBody', directComparison),
    hardened: webhookVerify('req.rawBody', safeComparison),
  },
  {
    id: 'webhook-raw-signature-bytes', engine: 'WebhookSec', file: 'github-webhook.ts', expected: ['WH002'],
    vulnerable: webhookVerify('JSON.stringify(req.body)', safeComparison), hardened: webhookVerify('req.rawBody', safeComparison),
  },
  {
    id: 'webhook-verification-enabled', engine: 'WebhookSec', file: 'webhook-billing.json', expected: ['WH003'],
    vulnerable: webhookSettings({ verifySignature: false }), hardened: webhookSettings({}),
  },
  {
    id: 'webhook-replay-window', engine: 'WebhookSec', file: 'webhook-billing.json', expected: ['WH005'],
    vulnerable: webhookSettings({ timestampTolerance: 1800 }), hardened: webhookSettings({}),
  },
  {
    id: 'csp-inline-script', engine: 'CSPForge', file: 'response-headers.json', expected: ['CS001'],
    vulnerable: cspHeaders(" 'unsafe-inline'"), hardened: cspHeaders(),
  },
  {
    id: 'csp-jsonp-allowlist', engine: 'CSPForge', file: 'response-headers.json', expected: ['CS005'],
    vulnerable: cspHeaders(' https://*.googleapis.com'), hardened: cspHeaders(),
  },
  {
    id: 'csp-broad-frame-ancestors', engine: 'CSPForge', file: 'response-headers.json', expected: ['CS008'],
    vulnerable: cspHeaders('', { framing: '*' }), hardened: cspHeaders(),
  },
  {
    id: 'csp-short-hsts', engine: 'CSPForge', file: 'response-headers.json', expected: ['CS013'],
    vulnerable: cspHeaders('', { hsts: 'max-age=300' }), hardened: cspHeaders(),
  },
  {
    id: 'cors-credentialed-reflection', engine: 'CORSGate', file: 'gateway.cors', expected: ['CG002'],
    vulnerable: cors('$http_origin'), hardened: cors(allowedOrigin),
  },
  {
    id: 'cors-credentialed-wildcard', engine: 'CORSGate', file: 'gateway.cors', expected: ['CG001'],
    vulnerable: cors('*'), hardened: cors(allowedOrigin),
  },
  {
    id: 'cors-credentialed-null-origin', engine: 'CORSGate', file: 'gateway.cors', expected: ['CG003'],
    vulnerable: cors('null'), hardened: cors(allowedOrigin),
  },
  {
    id: 'cors-credentialed-plaintext-origin', engine: 'CORSGate', file: 'gateway.cors', expected: ['CG006'],
    vulnerable: cors('http://portal.example.test'), hardened: cors(allowedOrigin),
  },
  {
    id: 'jwt-accept-unsigned-algorithm', engine: 'JWTLint', file: 'jwt-verifier.json', expected: ['JL014'],
    vulnerable: jwtVerifier(['none']), hardened: jwtVerifier(['RS256']),
  },
  {
    id: 'jwt-unpinned-verifier-algorithms', engine: 'JWTLint', file: 'jwt-verifier.json', expected: ['JL014'],
    vulnerable: jwtVerifier(['RS256', 'ES256']), hardened: jwtVerifier(['RS256']),
  },
  {
    id: 'jwt-placeholder-rsa-modulus', engine: 'JWTLint', file: 'jwks.json', expected: ['JL010'],
    vulnerable: jwks({ n: 'AQIDBA' }), hardened: jwks(),
  },
  {
    id: 'jwt-weak-hmac-jwk', engine: 'JWTLint', file: 'jwks.json', expected: ['JL009', 'JL011'],
    vulnerable: json({ keys: [{ kty: 'oct', alg: 'HS1', k: 'AQIDBA', kid: 'legacy-fixture', use: 'sig' }] }), hardened: jwks(),
  },
  {
    id: 'oauth-pkce-s256', engine: 'OAuthLint', file: 'oauth-client.json', expected: ['OA003'],
    vulnerable: oauthClient({ code_challenge_method: 'plain' }), hardened: oauthClient(),
  },
  {
    id: 'oauth-exact-redirect-match', engine: 'OAuthLint', file: 'oauth-client.json', expected: ['OA004'],
    vulnerable: oauthClient({ redirect_uri_match: 'prefix' }), hardened: oauthClient({ redirect_uri_match: 'exact' }),
  },
  {
    id: 'oauth-https-redirect', engine: 'OAuthLint', file: 'oauth-client.json', expected: ['OA005'],
    vulnerable: oauthClient({ redirect_uris: ['http://console.example.test/oauth/callback'] }), hardened: oauthClient(),
  },
  {
    id: 'oauth-require-state', engine: 'OAuthLint', file: 'oauth-client.json', expected: ['OA006'],
    vulnerable: oauthClient({ require_state: false }), hardened: oauthClient(),
  },
  {
    id: 'env-published-fake-credential', engine: 'EnvGuard', file: '.env.example', expected: ['EG006'],
    vulnerable: 'PAYMENTS_KEY=sk_live_FAKEFIXTURE0000\n', hardened: 'PAYMENTS_KEY=\n',
  },
  {
    id: 'env-placeholder-password', engine: 'EnvGuard', file: '.env', expected: ['EG005'],
    vulnerable: 'DB_HOST=db.example.test\nDB_PASSWORD=changeme\n', hardened: 'DB_HOST=db.example.test\n# DB_PASSWORD is injected at deployment.\n',
  },
  {
    id: 'env-duplicate-key', engine: 'EnvGuard', file: '.env', expected: ['EG007'],
    vulnerable: 'LOG_LEVEL=info\nLOG_LEVEL=debug\n', hardened: 'LOG_LEVEL=info\n',
  },
  {
    id: 'env-database-tls', engine: 'EnvGuard', file: '.env.production', expected: ['EG011'],
    vulnerable: 'DATABASE_URL=postgresql://db.example.test/catalog?sslmode=disable\n',
    hardened: 'DATABASE_URL=postgresql://db.example.test/catalog?sslmode=verify-full\n',
  },
]
