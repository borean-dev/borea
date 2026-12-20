export const RULE_IDS = [
  'OA001',
  'OA002',
  'OA003',
  'OA004',
  'OA005',
  'OA006',
  'OA007',
  'OA008',
  'OA009',
  'OA010',
  'OA011',
  'OA012',
  'OA013',
  'OA014',
] as const;

export type RuleId = (typeof RULE_IDS)[number];
export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type AuditTarget = 'client' | 'discovery' | 'authorization_url';

export interface RuleInfo {
  id: RuleId;
  slug: string;
  severity: Severity;
  title: string;
  summary: string;
  why: string;
  fix: string;
}

export const rules: Record<RuleId, RuleInfo> = {
  OA001: {
    id: 'OA001',
    slug: 'oa001-implicit-flow',
    severity: 'critical',
    title: 'Implicit flow is deprecated',
    summary:
      'Authorization requests and clients using response_type=token, id_token token or the implicit grant leak credentials through the browser URL and fragment history.',
    why: 'Implicit flow returns access tokens (and sometimes ID tokens) in the URL fragment. They leak into browser history, Referer chains, proxies, screenshots and XSS sinks, cannot be sender-constrained, and have no reliable client authentication. RFC 9700 and OAuth 2.1 remove implicit flow in favor of authorization code with PKCE S256.',
    fix: 'Use response_type=code with grant_types ["authorization_code"], PKCE S256, state and (for OIDC) nonce. Redeem the code server-side or in a PKCE-protected public client over TLS.',
  },
  OA002: {
    id: 'OA002',
    slug: 'oa002-password-grant',
    severity: 'high',
    title: 'Resource Owner Password Credentials grant is deprecated',
    summary:
      'The password grant trains users to type root credentials into third-party apps and bypasses consent, MFA and phishing-resistant login.',
    why: 'Resource Owner Password Credentials (ROPC) hands the user password directly to the client. The client can replay or store it, MFA and consent screens are bypassed, and OAuth 2.1 removes the grant entirely.',
    fix: 'Remove grant_types ["password"]. Migrate to authorization code with PKCE S256 against the identity provider, or use a device authorization flow for constrained input devices.',
  },
  OA003: {
    id: 'OA003',
    slug: 'oa003-missing-pkce-s256',
    severity: 'high',
    title: 'PKCE S256 is missing or weak',
    summary:
      'Authorization code requests require code_challenge with code_challenge_method=S256; missing PKCE or plain challenge methods allow authorization code interception.',
    why: 'Without PKCE, an attacker who intercepts the authorization code (malicious app on a mobile device, leaked redirect, proxy) can exchange it for tokens. code_challenge_method=plain exposes the verifier in the authorization request; only S256 binds the code to the client secret verifier.',
    fix: 'Generate a 43–128 character code_verifier per request, send code_challenge=base64url(SHA256(verifier)) with code_challenge_method=S256, and verify the verifier at the token endpoint.',
  },
  OA004: {
    id: 'OA004',
    slug: 'oa004-wildcard-redirect-uri',
    severity: 'critical',
    title: 'Wildcard or open redirect_uri',
    summary:
      'Wildcard hosts, prefix paths, dangerous schemes (javascript:, data:) or open root callback URLs let attackers redirect authorization codes and tokens to their own origin.',
    why: 'OAuth servers compare redirect_uri values. A wildcard or prefix rule (for example https://*.example.com/callback or https://app.example.com/*) can be registered or matched by an attacker-controlled subdomain or path, turning the identity provider into an open redirector that leaks codes and tokens. javascript: and data: URIs execute attacker script in the victim browser.',
    fix: 'Register exact HTTPS callback paths (no wildcard, no query or fragment, no trailing-slash prefix, never javascript:/data:). Match redirect_uri byte-for-byte at the authorization server.',
  },
  OA005: {
    id: 'OA005',
    slug: 'oa005-http-redirect-uri',
    severity: 'high',
    title: 'Insecure http:// redirect_uri',
    summary:
      'Non-loopback http:// callback URLs expose authorization codes and tokens to network attackers who can intercept or rewrite plaintext traffic.',
    why: 'Authorization codes and tokens returned to an http:// callback travel in cleartext and can be captured by anyone on the path. OAuth 2.1 allows http only for loopback native-app redirects (localhost, 127.0.0.1, ::1).',
    fix: 'Use https:// for every redirect_uri. For native apps use http://127.0.0.1 or http://localhost loopback redirects with PKCE S256, or a claimed private-use URI scheme.',
  },
  OA006: {
    id: 'OA006',
    slug: 'oa006-missing-state',
    severity: 'high',
    title: 'Missing state parameter (login CSRF)',
    summary:
      'An authorization request without an unguessable state parameter is vulnerable to login CSRF and authorization response injection.',
    why: 'Without state, an attacker can trick the victim into completing an authorization flow with the attacker account (login CSRF) or inject an authorization code into the victim session (code injection). The client cannot tell whether the response belongs to a request it started.',
    fix: 'Include a cryptographically random, single-use state value of at least 128 bits in every authorization request, bind it to the user session, and verify it before exchanging the code.',
  },
  OA007: {
    id: 'OA007',
    slug: 'oa007-missing-nonce-oidc',
    severity: 'high',
    title: 'Missing nonce on OIDC request',
    summary:
      'OpenID Connect requests with the openid scope must bind the ID token to the request with a nonce to prevent ID token replay and mix-up.',
    why: 'A nonce ties the issued ID token to the specific client session. Without it, a stolen or replayed ID token from another session or client cannot be detected by the relying party, enabling session fixation and token replay attacks.',
    fix: 'Generate a fresh random nonce per authorization request, include nonce=... in the OIDC request, and reject any ID token whose nonce claim does not match the stored value.',
  },
  OA008: {
    id: 'OA008',
    slug: 'oa008-public-client-secret',
    severity: 'critical',
    title: 'Client secret embedded in a public client',
    summary:
      'A SPA or mobile client with a client_secret cannot keep it confidential; the secret ships in JavaScript or the app bundle and can be extracted by anyone.',
    why: 'Public clients (SPA, mobile, desktop) run on user-controlled devices. Any client_secret in the config, bundle or app binary is readable by every user and attacker, letting them impersonate the client or bypass token endpoint authentication.',
    fix: 'Remove client_secret from public clients and set token_endpoint_auth_method to "none". Protect the client with PKCE S256, exact redirect_uri registration and short-lived tokens.',
  },
  OA009: {
    id: 'OA009',
    slug: 'oa009-auth-method-none-confidential',
    severity: 'high',
    title: 'Confidential client uses token_endpoint_auth_method none',
    summary:
      'A server-side or confidential client that authenticates with "none" can be impersonated at the token endpoint by anyone holding a stolen authorization code.',
    why: 'Confidential clients run on servers that can protect credentials. Declaring token_endpoint_auth_method "none" waives client authentication, so a stolen authorization code or refresh token can be redeemed without proving client identity.',
    fix: 'Configure token_endpoint_auth_method to "private_key_jwt" (preferred) or "client_secret_basic" with a strong rotated secret, and keep PKCE S256 enabled.',
  },
  OA010: {
    id: 'OA010',
    slug: 'oa010-overly-broad-scopes',
    severity: 'medium',
    title: 'Overly broad or unsafe OAuth scopes',
    summary:
      'Wildcard, admin or offline_access scopes without consent and refresh-token rotation grant far more authority than the client needs.',
    why: 'Wildcard scopes (and admin/root scopes) turn a small client compromise into full tenant takeover. offline_access issues long-lived refresh tokens; without explicit consent and rotation a stolen refresh token keeps access indefinitely.',
    fix: 'Request least-privilege scopes only. Remove wildcards and admin/root scopes, require explicit user consent for offline_access, and pair offline_access with refresh-token rotation.',
  },
  OA011: {
    id: 'OA011',
    slug: 'oa011-secrets-in-url-query',
    severity: 'critical',
    title: 'Access token or secret in URL query string',
    summary:
      'Tokens, client_secret or other credentials passed in URL query parameters leak into access logs, browser history, Referer headers and monitoring systems.',
    why: 'URL query strings are recorded everywhere: reverse-proxy logs, CDN logs, browser history, analytics and error trackers. A secret or access token in the authorization URL is effectively published to every hop and can be replayed by an attacker.',
    fix: 'Never send access_token, id_token, refresh_token, client_secret or API keys in query parameters. Use authorization code + PKCE S256 and keep secrets out of URLs (client authentication belongs in headers or signed assertions).',
  },
  OA012: {
    id: 'OA012',
    slug: 'oa012-discovery-issuer-endpoints',
    severity: 'high',
    title: 'OIDC discovery issuer mismatch or insecure endpoints',
    summary:
      'Discovery metadata with a mismatched issuer or http:// endpoints allows mix-up attacks and downgrades metadata retrieval to cleartext.',
    why: 'Clients rely on the discovery document to choose authorization and token endpoints. A mismatched issuer enables mix-up attacks across identity providers, and http:// endpoints expose codes and tokens to anyone who can tamper with the network path.',
    fix: 'Serve every discovery endpoint and the issuer over https:// under the expected issuer origin. Ensure issuer exactly matches the configured issuer and all endpoint URLs are https://.',
  },
  OA013: {
    id: 'OA013',
    slug: 'oa013-unsafe-id-token-algs',
    severity: 'high',
    title: 'Unsafe ID token signing algorithms',
    summary:
      'Discovery metadata advertising id_token_signing_alg_values_supported "none" or symmetric HS256 alongside asymmetric keys enables unsigned or forged ID tokens.',
    why: 'Advertising "none" lets clients accept unsigned ID tokens. Mixing HS256 with asymmetric algorithms (RS256/ES256) enables algorithm-confusion attacks where a public key is abused as an HMAC secret.',
    fix: 'Advertise only asymmetric algorithms such as RS256, PS256 or ES256. Remove "none" and do not publish HS* algorithms alongside asymmetric signing keys.',
  },
  OA014: {
    id: 'OA014',
    slug: 'oa014-refresh-rotation-session-ttl',
    severity: 'medium',
    title: 'Missing refresh-token rotation or excessive session TTL',
    summary:
      'Public clients issuing refresh tokens without rotation, or sessions lasting days, turn a single token theft into long-lived account access.',
    why: 'Public clients cannot protect refresh tokens like server secrets. Without rotation and reuse detection a stolen refresh token remains valid until expiry; long session/access-token TTLs extend the breach window and defeat re-authentication.',
    fix: 'Enable refresh-token rotation with reuse detection on public clients, bound access tokens to one hour or less, keep session TTLs short, and re-authenticate for sensitive operations.',
  },
};

export const ruleList: RuleInfo[] = RULE_IDS.map((id) => rules[id]);
export function rulePath(id: RuleId): string {
  return `/rules/${rules[id].slug}`;
}

export class AuditInputError extends Error {}
export const InputError = AuditInputError;

export interface Finding {
  rule: RuleId;
  ruleId: RuleId;
  severity: Severity;
  title: string;
  message: string;
  attack: string;
  fix: string;
  target: AuditTarget;
  file: string;
  line: number;
  location?: string;
}

export interface ReportSummary {
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  rules: RuleId[];
}

export interface Report {
  product: 'oauthlint';
  filename: string;
  scanned: { client: boolean; discovery: boolean; authorizationUrl: boolean };
  findings: Finding[];
  byRule: Partial<Record<RuleId, number>>;
  summary: ReportSummary;
  hardenedConfig: Record<string, unknown>;
  hardenedAuthorizationUrl: string;
  errors: string[];
}

export interface AuditInput {
  filename?: string;
  config?: unknown;
  discovery?: unknown;
  authorizationUrl?: unknown;
  url?: unknown;
  raw?: unknown;
  content?: unknown;
}

type Json = Record<string, unknown>;

export function isRecord(value: unknown): value is Json {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function firstString(obj: Json, keys: string[]): string | undefined {
  for (const key of keys) {
    const value = obj[key];
    if (typeof value === 'string' && value.trim()) return value.trim();
  }
  return undefined;
}

function firstBoolean(obj: Json, keys: string[]): boolean | undefined {
  for (const key of keys) {
    if (key in obj && typeof obj[key] === 'boolean') return obj[key] as boolean;
  }
  return undefined;
}

function firstNumber(obj: Json, keys: string[]): number | undefined {
  for (const key of keys) {
    const value = obj[key];
    if (typeof value === 'number' && Number.isFinite(value)) return value;
    if (typeof value === 'string' && /^\d+$/.test(value.trim())) return Number(value.trim());
  }
  return undefined;
}

function stringList(value: unknown): string[] {
  if (typeof value === 'string') {
    return value
      .split(/[\s,]+/)
      .map((part) => part.trim())
      .filter(Boolean);
  }
  if (Array.isArray(value)) {
    const out: string[] = [];
    for (const item of value) {
      if (typeof item === 'string') {
        for (const part of item.split(/[\s,]+/)) if (part.trim()) out.push(part.trim());
      }
    }
    return out;
  }
  return [];
}

function hasSecretValue(obj: Json): boolean {
  for (const key of ['client_secret', 'clientSecret', 'client_secret_value']) {
    const value = obj[key];
    if (typeof value === 'string' && value.trim()) return true;
  }
  return false;
}

function parseJsonValue(value: unknown, label: string): Json {
  if (isRecord(value)) return value;
  if (typeof value !== 'string') throw new AuditInputError(`${label} must be JSON`);
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw new AuditInputError(`${label} is not valid JSON`);
  }
  if (!isRecord(parsed)) throw new AuditInputError(`${label} must be a JSON object`);
  return parsed;
}

function looksLikeDiscovery(obj: Json): boolean {
  const endpoints = [
    'authorization_endpoint',
    'token_endpoint',
    'jwks_uri',
    'userinfo_endpoint',
    'registration_endpoint',
    'response_types_supported',
    'grant_types_supported',
    'code_challenge_methods_supported',
    'id_token_signing_alg_values_supported',
    'token_endpoint_auth_methods_supported',
  ];
  const matched = endpoints.filter((key) => key in obj).length;
  if (matched >= 2) return true;
  return 'issuer' in obj && matched >= 1;
}

const URL_KEYS = ['authorization_url', 'authorizationUrl', 'authorize_url', 'authorizeUrl', 'auth_url', 'authUrl'];
const REDIRECT_KEYS = [
  'redirect_uris', 'redirectUris', 'redirect_uri', 'redirectUri', 'callback_urls', 'callbacks', 'reply_urls',
];

export interface DetectedInput {
  kind: 'authorization_url' | 'client_config' | 'oidc_discovery';
  authorizationUrl?: string;
  config?: Json;
  discovery?: Json;
}

export function detectInput(raw: unknown): DetectedInput {
  if (isRecord(raw)) {
    const directClientKeys = [
      'client_id',
      'clientId',
      ...REDIRECT_KEYS,
      'grant_types',
      'grantTypes',
      'response_types',
      'responseTypes',
      'token_endpoint_auth_method',
      'client_secret',
      'client_type',
    ];
    const hasDirectClient = directClientKeys.some((key) => key in raw);
    const nestedConfig = [raw.client, raw.client_config, raw.config].find(
      (value): value is Json => isRecord(value),
    );
    const nestedDiscovery = [
      raw.discovery,
      raw.discovery_document,
      raw.openid_configuration,
    ].find((value): value is Json => isRecord(value));
    const wrapper = !hasDirectClient && !looksLikeDiscovery(raw);
    const config = wrapper
      ? nestedConfig
      : looksLikeDiscovery(raw) && !hasDirectClient
        ? undefined
        : raw;
    const discovery = wrapper
      ? nestedDiscovery
      : looksLikeDiscovery(raw)
        ? raw
        : nestedDiscovery;
    const url =
      firstString(raw, URL_KEYS) ??
      firstString(wrapper && nestedConfig ? nestedConfig : {}, URL_KEYS) ??
      (wrapper ? firstString(raw, ['url']) : undefined);
    if (!config && !discovery && !url)
      throw new AuditInputError('Expected OAuth client config JSON, OIDC discovery JSON, or an authorization URL');
    return {
      kind: url ? 'authorization_url' : discovery ? 'oidc_discovery' : 'client_config',
      ...(url ? { authorizationUrl: url } : {}),
      ...(config ? { config } : {}),
      ...(discovery ? { discovery } : {}),
    };
  }
  if (typeof raw !== 'string')
    throw new AuditInputError('Expected OAuth client config JSON, OIDC discovery JSON, or an authorization URL');
  const trimmed = raw.trim();
  if (!trimmed)
    throw new AuditInputError('Expected OAuth client config JSON, OIDC discovery JSON, or an authorization URL');
  if (
    /^https?:\/\//i.test(trimmed) ||
    /^[a-z][a-z0-9+.-]*:\/\/[^\s]+/i.test(trimmed)
  ) {
    return { kind: 'authorization_url', authorizationUrl: trimmed };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    throw new AuditInputError(
      'Expected OAuth client config JSON, OIDC discovery JSON, or an authorization URL',
    );
  }
  if (!isRecord(parsed)) throw new AuditInputError('Input JSON must be an object');
  return detectInput(parsed);
}

interface ParsedAuthUrl {
  url: URL;
  search: URLSearchParams;
  hash: URLSearchParams;
}

function parseAuthorizationUrl(raw: string): ParsedAuthUrl | null {
  let url: URL;
  try {
    url = new URL(raw.trim());
  } catch {
    return null;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
  const hash = new URLSearchParams(url.hash.replace(/^#/, ''));
  return { url, search: url.searchParams, hash };
}

function isLoopbackHost(hostname: string): boolean {
  const host = hostname.replace(/^\[|\]$/g, '').toLowerCase();
  return (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host === '::1' ||
    host === '127.0.0.1' ||
    /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host)
  );
}

interface Collected {
  values?: string[];
  notes: string[];
}

function addNote(store: Map<RuleId, Collected>, rule: RuleId, note: string, value?: string): void {
  let entry = store.get(rule);
  if (!entry) {
    entry = { notes: [] };
    store.set(rule, entry);
  }
  if (!entry.notes.includes(note)) entry.notes.push(note);
  if (value) {
    entry.values ??= [];
    if (!entry.values.includes(value)) entry.values.push(value);
  }
}

const SENSITIVE_QUERY_KEYS = new Set([
  'code_verifier',
  'client_assertion',
  'id_token_hint',
  'access_token',
  'token',
  'id_token',
  'refresh_token',
  'client_secret',
  'clientsecret',
  'secret',
  'api_key',
  'apikey',
  'password',
  'bearer',
  'auth_token',
  'session_token',
]);

interface ClientFields {
  raw: Json;
  typeRaw: string;
  kind: 'public' | 'confidential' | 'unknown';
  redirectUris: string[];
  grantTypes: string[];
  responseTypes: string[];
  scopes: string[];
  tokenAuthMethod: string;
  hasSecret: boolean;
  codeChallengeMethod?: string;
  codeChallengeMethods: string[];
  pkceFlag?: boolean;
  pkceString?: string;
  refreshRotation?: boolean;
  consent?: boolean;
}

function readClient(raw: Json): ClientFields {
  const typeRaw = (
    firstString(raw, ['client_type', 'clientType', 'application_type', 'applicationType', 'type']) ?? ''
  ).toLowerCase();
  const tokenAuthMethod = (
    firstString(raw, [
      'token_endpoint_auth_method',
      'tokenEndpointAuthMethod',
      'auth_method',
      'authMethod',
    ]) ?? ''
  ).toLowerCase();
  const hasSecret = hasSecretValue(raw);
  const publicAliases = ['spa', 'public', 'native', 'mobile', 'browser', 'desktop', 'client-side'];
  const confidentialAliases = [
    'confidential',
    'server',
    'web',
    'backend',
    'service',
    'daemon',
    'machine',
    'web-server',
  ];
  let kind: ClientFields['kind'] = 'unknown';
  if (publicAliases.includes(typeRaw)) kind = 'public';
  else if (confidentialAliases.includes(typeRaw)) kind = 'confidential';
  else if (raw.public === true || raw.is_public === true || raw.isPublic === true) kind = 'public';
  else if (raw.confidential === true || raw.is_confidential === true || raw.isConfidential === true)
    kind = 'confidential';
  else if (tokenAuthMethod === 'none') kind = 'public';
  else if (
    ['client_secret_basic', 'client_secret_post', 'client_secret_jwt', 'private_key_jwt'].includes(
      tokenAuthMethod,
    )
  )
    kind = 'confidential';
  else if (hasSecret) kind = 'confidential';

  const redirectUris: string[] = [];
  for (const key of REDIRECT_KEYS) {
    const value = raw[key];
    if (typeof value === 'string') {
      for (const uri of value.split(/[\s,]+/)) if (uri) redirectUris.push(uri);
    } else if (Array.isArray(value)) {
      for (const uri of value) if (typeof uri === 'string' && uri.trim()) redirectUris.push(uri.trim());
    }
  }

  const grantTypes = stringList(raw.grant_types ?? raw.grantTypes ?? raw.grants).map((v) =>
    v.toLowerCase(),
  );
  const responseTypes = stringList(
    raw.response_types ?? raw.responseTypes ?? raw.response_type ?? raw.responseType,
  ).map((v) => v.toLowerCase());
  const scopes = stringList(raw.scope ?? raw.scopes ?? raw.allowed_scopes ?? raw.allowedScopes);

  const method =
    firstString(raw, ['code_challenge_method', 'codeChallengeMethod', 'pkce_method', 'pkceMethod']) ??
    undefined;
  const methodList = stringList(
    raw.code_challenge_methods ?? raw.codeChallengeMethods ?? raw.pkce_methods ?? raw.pkceMethods,
  );
  const pkceFlag = firstBoolean(raw, [
    'pkce',
    'use_pkce',
    'require_pkce',
    'pkce_required',
    'usePkce',
    'requirePkce',
  ]);
  const pkceString = typeof raw.pkce === 'string' ? raw.pkce.trim() : undefined;
  const refreshRotation = firstBoolean(raw, [
    'refresh_token_rotation',
    'rotate_refresh_tokens',
    'refreshTokenRotation',
    'rotateRefreshTokens',
    'refresh_token_rotation_enabled',
  ]);
  const consent =
    firstBoolean(raw, [
      'require_consent',
      'consent_required',
      'consentRequired',
      'offline_access_consent',
    ]) === true;

  return {
    raw,
    typeRaw,
    kind,
    redirectUris,
    grantTypes,
    responseTypes,
    scopes,
    tokenAuthMethod,
    hasSecret,
    codeChallengeMethod: method,
    codeChallengeMethods: methodList,
    pkceFlag,
    pkceString,
    refreshRotation,
    consent,
  };
}

function responseTypeHasImplicit(value: string): boolean {
  const parts = value.toLowerCase().split(/\s+/).filter(Boolean);
  return parts.includes('token') || parts.includes('id_token');
}

function responseTypeHasCode(value: string): boolean {
  return value.toLowerCase().split(/\s+/).includes('code');
}

function isAdminScope(scope: string): boolean {
  const lower = scope.trim().toLowerCase();
  return (
    lower === '*' ||
    lower.includes('*') ||
    lower.includes('admin') ||
    lower === 'root' ||
    lower === 'superuser' ||
    lower === 'full_access' ||
    lower === 'write:all'
  );
}

// Client IDs and scopes can themselves be URIs. Never copy nested URL credentials.
function hasUrlCredentials(value: string): boolean {
  return /[?#]|\/\/[^/]*@/.test(value);
}

function safeScopeList(scopes: string[]): string[] {
  const out: string[] = [];
  for (const scope of scopes) {
    const lower = scope.toLowerCase();
    if (!scope || isAdminScope(scope) || lower === 'offline_access' || hasUrlCredentials(scope)) continue;
    if (!out.includes(scope)) out.push(scope);
  }
  return out.length ? out : ['openid', 'profile', 'email'];
}

function endpointUrl(value: unknown): URL | null {
  if (typeof value !== 'string' || !value.trim()) return null;
  let url: URL;
  try {
    url = new URL(value.trim());
  } catch {
    return null;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
  return url;
}

const DISCOVERY_ENDPOINT_KEYS = [
  'authorization_endpoint',
  'token_endpoint',
  'jwks_uri',
  'userinfo_endpoint',
  'registration_endpoint',
  'revocation_endpoint',
  'introspection_endpoint',
  'end_session_endpoint',
  'device_authorization_endpoint',
  'pushed_authorization_request_endpoint',
];

const ASYMMETRIC_ALG = /^(RS|PS|ES)\d+$|^EdDSA$|^Ed\d+$/i;
const SYMMETRIC_ALG = /^HS\d+$/i;

// Only HTTP(S) origins and paths belong in evidence or generated requests.
function publicEndpoint(url: URL): string {
  return url.origin + url.pathname;
}

function publicIssuer(value: unknown): string | undefined {
  const url = endpointUrl(value);
  if (url?.protocol !== 'https:') return undefined;
  return url.pathname === '/' ? url.origin : publicEndpoint(url);
}

function hardenedClientConfig(
  client: ClientFields | undefined,
  authUrls: ParsedAuthUrl[],
  discovery: Json | undefined,
  safeRedirects: string[],
): Json {
  const clientId =
    (client && firstString(client.raw, ['client_id', 'clientId'])) ??
    authUrls.map((u) => u.search.get('client_id')).find(Boolean) ??
    'your-client-id';
  const publicClient = !client || client.kind !== 'confidential';
  const scopes = client?.scopes ?? [];
  const urlScopes = authUrls.flatMap((u) =>
    stringList(u.search.get('scope') ?? u.search.get('scopes') ?? ''),
  );
  const safeScopes = safeScopeList([...scopes, ...urlScopes]);
  const issuer =
    (client && firstString(client.raw, ['issuer', 'expected_issuer'])) ??
    (discovery && typeof discovery.issuer === 'string' ? discovery.issuer.trim() : undefined);
  const safeIssuer = publicIssuer(issuer);

  const config: Json = {
    client_id: hasUrlCredentials(clientId) ? 'your-client-id' : clientId,
    client_type: publicClient ? 'spa' : 'confidential',
    redirect_uris: safeRedirects.length ? safeRedirects : ['https://app.example.com/callback'],
    response_types: ['code'],
    grant_types: ['authorization_code', 'refresh_token'],
    token_endpoint_auth_method: publicClient ? 'none' : 'private_key_jwt',
    code_challenge_method: 'S256',
    require_pkce: true,
    require_state: true,
    require_nonce: true,
    require_consent_for_offline_access: true,
    refresh_token_rotation: true,
    reuse_detection: true,
    session_ttl_seconds: 3600,
    access_token_ttl_seconds: 900,
    scope: safeScopes.join(' '),
  };
  if (safeIssuer) config.issuer = safeIssuer;
  return config;
}

function hardenedDiscoveryConfig(discovery: Json): Json {
  const issuer = publicIssuer(discovery.issuer) ?? 'https://idp.example.com';
  const httpToHttps = (value: unknown, fallback: string): string => {
    if (typeof value !== 'string' || !value.trim()) return fallback;
    const url = endpointUrl(value);
    if (!url) return fallback;
    url.protocol = 'https:';
    return publicEndpoint(url);
  };
  const algs = stringList(discovery.id_token_signing_alg_values_supported).filter(
    (alg) => ASYMMETRIC_ALG.test(alg),
  );
  const safeAlgs = algs.length ? algs : ['RS256', 'ES256'];
  return {
    issuer,
    authorization_endpoint: httpToHttps(discovery.authorization_endpoint, `${issuer}/authorize`),
    token_endpoint: httpToHttps(discovery.token_endpoint, `${issuer}/token`),
    jwks_uri: httpToHttps(discovery.jwks_uri, `${issuer}/jwks`),
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    code_challenge_methods_supported: ['S256'],
    token_endpoint_auth_methods_supported: ['private_key_jwt', 'client_secret_basic'],
    id_token_signing_alg_values_supported: safeAlgs,
    scopes_supported: ['openid', 'profile', 'email'],
  };
}

function hardenedAuthUrl(
  authUrls: ParsedAuthUrl[],
  hardenedConfig: Json,
  discovery: Json | undefined,
): string {
  const endpoint = authUrls[0]?.url ?? endpointUrl(discovery?.authorization_endpoint);
  const base = endpoint ? publicEndpoint(endpoint) : 'https://idp.example.com/authorize';
  const scope = String(hardenedConfig.scope ?? 'openid profile email');
  const params = new URLSearchParams({
    client_id: String(hardenedConfig.client_id ?? 'your-client-id'),
    redirect_uri: Array.isArray(hardenedConfig.redirect_uris)
      ? hardenedConfig.redirect_uris[0]
      : 'https://app.example.com/callback',
    response_type: 'code',
    scope,
  });
  const nonce = scope.split(/\s+/).includes('openid') ? '&nonce=<GENERATE_RANDOM_NONCE>' : '';
  return `${base}?${params}&state=<GENERATE_RANDOM_STATE>${nonce}&code_challenge=<PKCE_S256_CHALLENGE>&code_challenge_method=S256`;
}

function buildFinding(
  id: RuleId,
  target: AuditTarget,
  message: string,
  file: string,
  location?: string,
): Finding {
  const rule = rules[id];
  return {
    rule: id,
    ruleId: id,
    severity: rule.severity,
    title: rule.title,
    message,
    attack: rule.why,
    fix: rule.fix,
    target,
    file,
    line: 1,
    ...(location ? { location } : {}),
  };
}

function targetOrder(target: AuditTarget): number {
  if (target === 'client') return 0;
  if (target === 'discovery') return 1;
  return 2;
}

export function auditRaw(
  input: AuditInput,
  onRedirectHost?: (host: string, target: AuditTarget) => void,
): Report {
  const file =
    typeof input.filename === 'string' && input.filename.trim()
      ? input.filename.trim().slice(0, 120)
      : 'oauth-config.json';
  const errors: string[] = [];
  let configObj: Json | undefined;
  let discoveryObj: Json | undefined;
  const authUrlStrings = new Set<string>();

  const parse = <T>(read: () => T): T | undefined => {
    try {
      return read();
    } catch (err) {
      if (!(err instanceof AuditInputError)) throw err;
      errors.push(err.message);
      return undefined;
    }
  };
  const addAuthUrl = (value: unknown): void => {
    if (value === undefined) return;
    if (typeof value === 'string' && value.trim()) authUrlStrings.add(value.trim());
    else errors.push('Invalid authorization URL');
  };
  const raw = input.raw !== undefined ? input.raw : input.content;
  if (raw !== undefined) {
    const detected = parse(() => detectInput(raw));
    configObj = detected?.config;
    discoveryObj = detected?.discovery;
    addAuthUrl(detected?.authorizationUrl);
  }
  if (input.config !== undefined) {
    const detected = parse(() => detectInput(parseJsonValue(input.config, 'Client config')));
    configObj = detected?.config ?? configObj;
    discoveryObj ??= detected?.discovery;
    addAuthUrl(detected?.authorizationUrl);
  }
  if (configObj && !discoveryObj) {
    const nested = configObj.discovery ?? configObj.openid_configuration ?? configObj.openidConfiguration;
    if (nested !== undefined)
      discoveryObj = parse(() => parseJsonValue(nested, 'Nested discovery document'));
  }
  if (input.discovery !== undefined) {
    const explicitDiscovery = parse(() => parseJsonValue(input.discovery, 'OIDC discovery document'));
    if (explicitDiscovery) discoveryObj = explicitDiscovery;
  }
  addAuthUrl(input.authorizationUrl);
  addAuthUrl(input.url);
  if (configObj) {
    for (const key of URL_KEYS) addAuthUrl(configObj[key]);
  }

  const client = configObj ? readClient(configObj) : undefined;
  const authUrls: ParsedAuthUrl[] = [];
  for (const raw of authUrlStrings) {
    const parsed = parseAuthorizationUrl(raw);
    if (!parsed) errors.push('Invalid authorization URL');
    else authUrls.push(parsed);
  }

  if (!configObj && !discoveryObj && !authUrls.length && !errors.length) {
    throw new AuditInputError(
      'Expected OAuth client config JSON, OIDC discovery JSON, or an authorization URL',
    );
  }

  const issues = new Map<RuleId, { note: string; target: AuditTarget; location?: string }[]>();
  const add = (id: RuleId, note: string, target: AuditTarget, location?: string): void => {
    const list = issues.get(id) ?? [];
    if (!list.some((item) => item.note === note)) list.push({ note, target, ...(location ? { location } : {}) });
    issues.set(id, list);
  };

  // ---- OA001 Implicit flow -------------------------------------------------
  if (client) {
    if (
      client.grantTypes.includes('implicit') ||
      (client.raw.flow !== undefined && stringList(client.raw.flow).some((v) => v.toLowerCase() === 'implicit'))
    ) {
      add('OA001', 'grant_types includes implicit', 'client', 'grant_types');
    }
    for (const responseType of client.responseTypes) {
      if (responseTypeHasImplicit(responseType)) {
        add('OA001', `response_types includes implicit response "${responseType}"`, 'client', 'response_types');
      }
    }
  }
  for (const parsed of authUrls) {
    const rt = parsed.search.get('response_type');
    if (rt && responseTypeHasImplicit(rt)) {
      add('OA001', `authorization request uses response_type=${rt}`, 'authorization_url', 'response_type');
    }
  }

  // ---- OA002 Resource Owner Password Credentials ---------------------------
  if (client) {
    const ropc = client.grantTypes.find((grant) =>
      ['password', 'ropc', 'resource_owner_password', 'resource_owner_password_credentials'].includes(grant),
    );
    if (ropc) add('OA002', 'grant_types includes the deprecated password grant', 'client', 'grant_types');
  }

  // ---- OA003 PKCE S256 -----------------------------------------------------
  let configPkceOk = false;
  if (client) {
    const method = client.codeChallengeMethod?.toUpperCase();
    const methods = client.codeChallengeMethods.map((item) => item.toUpperCase());
    if (method) configPkceOk = method === 'S256';
    else if (methods.length) configPkceOk = methods.includes('S256');
    else if (client.pkceString) configPkceOk = client.pkceString.toUpperCase() === 'S256';
    else configPkceOk = false;

    if (client.pkceFlag === false && !configPkceOk)
      add('OA003', 'PKCE is explicitly disabled in client config', 'client', 'pkce');

    const hasCodeFlow =
      client.grantTypes.includes('authorization_code') ||
      client.responseTypes.some((rt) => responseTypeHasCode(rt)) ||
      authUrls.some((u) => responseTypeHasCode(u.search.get('response_type') ?? ''));
    const needsPkce = client.kind === 'public' || hasCodeFlow;
    if (needsPkce && !configPkceOk) {
      if (method && method !== 'S256') {
        add('OA003', `code_challenge_method is "${client.codeChallengeMethod}" instead of S256`, 'client', 'code_challenge_method');
      } else if (methods.length && !methods.includes('S256')) {
        add('OA003', `code_challenge_methods (${client.codeChallengeMethods.join(', ')}) do not include S256`, 'client', 'code_challenge_methods');
      } else {
        add('OA003', 'authorization code / public client config omits code_challenge_method S256', 'client', 'code_challenge_method');
      }
    }
  }
  for (const parsed of authUrls) {
    const rt = parsed.search.get('response_type') ?? '';
    if (!responseTypeHasCode(rt)) continue;
    const challenge = parsed.search.get('code_challenge')?.trim() ?? '';
    const method = parsed.search.get('code_challenge_method')?.trim() ?? '';
    if (!challenge) {
      add('OA003', 'authorization request omits code_challenge (PKCE)', 'authorization_url', 'code_challenge');
    }
    if (method && method.toUpperCase() !== 'S256') {
      add('OA003', `authorization request uses code_challenge_method=${method} instead of S256`, 'authorization_url', 'code_challenge_method');
    } else if (challenge && !method) {
      add('OA003', 'authorization request sends code_challenge without code_challenge_method=S256 (defaults to plain)', 'authorization_url', 'code_challenge_method');
    }
  }
  if (discoveryObj) {
    const methodsRaw = discoveryObj.code_challenge_methods_supported;
    const methods = stringList(methodsRaw).map((item) => item.toUpperCase());
    const supportsCode =
      stringList(discoveryObj.response_types_supported).some((rt) => responseTypeHasCode(rt)) ||
      stringList(discoveryObj.grant_types_supported).some((g) => g.toLowerCase() === 'authorization_code');
    if (methodsRaw !== undefined) {
      if (!methods.includes('S256'))
        add('OA003', `discovery code_challenge_methods_supported (${methods.join(', ') || 'empty'}) omits S256`, 'discovery', 'code_challenge_methods_supported');
    } else if (supportsCode) {
      add('OA003', 'discovery metadata does not advertise code_challenge_methods_supported S256', 'discovery', 'code_challenge_methods_supported');
    }
  }

  // ---- OA004 / OA005 redirect_uri -----------------------------------------
  const safeRedirects: string[] = [];
  const checkRedirect = (uri: string, target: AuditTarget, location: string): void => {
    let parsed: URL;
    try {
      parsed = new URL(uri);
    } catch {
      add('OA004', 'redirect_uri is not an absolute URL', target, location);
      return;
    }
    onRedirectHost?.(parsed.hostname, target);
    if (/^(javascript|data|vbscript|file|blob):$/.test(parsed.protocol)) {
      add('OA004', `redirect_uri uses a dangerous scheme: ${parsed.protocol}`, target, location);
      return;
    }
    const http = parsed.protocol === 'http:' || parsed.protocol === 'https:';
    if (uri.includes('*')) {
      const evidence = http ? `: ${publicEndpoint(parsed)}` : '';
      add('OA004', `redirect_uri contains a wildcard${evidence}`, target, location);
      return;
    }
    if (!http) return;
    const evidence = publicEndpoint(parsed);
    if (parsed.username || parsed.password)
      add('OA004', `redirect_uri contains userinfo: ${evidence}`, target, location);
    if (parsed.pathname === '/') {
      add('OA004', `redirect_uri registers an open root callback: ${evidence}`, target, location);
    } else if (parsed.pathname.endsWith('/')) {
      add('OA004', `redirect_uri has a trailing-slash prefix path: ${evidence}`, target, location);
    }
    if (parsed.search || parsed.hash)
      add('OA004', `redirect_uri contains a query or fragment: ${evidence}`, target, location);
    if (parsed.protocol === 'http:' && !isLoopbackHost(parsed.hostname))
      add('OA005', `redirect_uri uses insecure http:// for a non-loopback host: ${evidence}`, target, location);
    if (
      safeRedirects.length < 5 && parsed.protocol === 'https:' && !parsed.pathname.endsWith('/') &&
      !parsed.username && !parsed.password && !parsed.search && !parsed.hash
    ) safeRedirects.push(evidence);
  };
  if (client) {
    for (const uri of client.redirectUris) checkRedirect(uri, 'client', 'redirect_uris');
    const matchMode = firstString(client.raw, [
      'redirect_uri_match',
      'redirect_uri_matching',
      'redirectUriMatch',
    ])?.toLowerCase();
    if (matchMode && ['prefix', 'wildcard', 'starts_with', 'startswith', 'regex'].includes(matchMode))
      add('OA004', `redirect_uri matching mode "${matchMode}" allows redirect_uri confusion`, 'client', 'redirect_uri_match');
    if (firstBoolean(client.raw, ['allow_wildcard_redirect_uris', 'allow_wildcard_redirect_uri']) === true)
      add('OA004', 'wildcard redirect URIs are enabled', 'client', 'allow_wildcard_redirect_uris');
    if (firstString(client.raw, ['redirect_uri_prefix', 'redirectUriPrefix']))
      add('OA004', 'redirect_uri_prefix allows prefix-based matching', 'client', 'redirect_uri_prefix');
  }
  for (const parsed of authUrls) {
    for (const uri of parsed.search.getAll('redirect_uri'))
      checkRedirect(uri, 'authorization_url', 'redirect_uri');
  }

  // ---- OA006 state ---------------------------------------------------------
  for (const parsed of authUrls) {
    const state = parsed.search.get('state');
    if (!state || !state.trim()) {
      add('OA006', 'authorization request omits the state parameter', 'authorization_url', 'state');
    }
  }
  if (client) {
    const stateFlag = firstBoolean(client.raw, [
      'use_state',
      'require_state',
      'state_required',
      'stateRequired',
      'useState',
    ]);
    if (stateFlag === false || client.raw.state === false) {
      add('OA006', 'client config explicitly disables the state parameter', 'client', 'state');
    }
  }

  // ---- OA007 nonce ---------------------------------------------------------
  const configScopesLower = (client?.scopes ?? []).map((s) => s.toLowerCase());
  const configHasOpenid = configScopesLower.includes('openid');
  const urlHasOpenid = authUrls.some((u) =>
    stringList(u.search.get('scope') ?? '').some((s) => s.toLowerCase() === 'openid'),
  );
  for (const parsed of authUrls) {
    const scopes = stringList(parsed.search.get('scope') ?? '').map((s) => s.toLowerCase());
    if (!scopes.includes('openid')) continue;
    const nonce = parsed.search.get('nonce');
    if (!nonce || !nonce.trim()) {
      add('OA007', 'OIDC authorization request with openid scope omits the nonce parameter', 'authorization_url', 'nonce');
    }
  }
  if (client) {
    const nonceFlag = firstBoolean(client.raw, [
      'use_nonce',
      'require_nonce',
      'nonce_required',
      'nonceRequired',
      'useNonce',
    ]);
    const nonceDisabled = nonceFlag === false || client.raw.nonce === false;
    if (configHasOpenid && nonceDisabled) {
      add('OA007', 'client config disables the nonce parameter for openid requests', 'client', 'nonce');
    }
  }
  if (urlHasOpenid && configHasOpenid && client && !authUrls.some((u) => u.search.get('nonce')?.trim())) {
    // URL-level finding already covers this; nothing extra to add.
  }

  // ---- OA008 client_secret in a public client -----------------------------
  if (client && client.kind === 'public') {
    if (client.hasSecret) {
      add('OA008', 'client_secret is configured on a public SPA/mobile client; remove it and use PKCE S256', 'client', 'client_secret');
    }
    if (['client_secret_basic', 'client_secret_post', 'client_secret_jwt'].includes(client.tokenAuthMethod)) {
      add('OA008', `public client declares token_endpoint_auth_method=${client.tokenAuthMethod}`, 'client', 'token_endpoint_auth_method');
    }
  }

  // ---- OA009 auth method none on a confidential client --------------------
  if (
    client &&
    client.kind === 'confidential' &&
    client.tokenAuthMethod === 'none'
  ) {
    add('OA009', 'confidential client declares token_endpoint_auth_method "none"', 'client', 'token_endpoint_auth_method');
  }

  // ---- OA010 overly broad scopes ------------------------------------------
  const allScopes: { scope: string; location: string; target: AuditTarget }[] = [];
  if (client) for (const scope of client.scopes) allScopes.push({ scope, location: 'scope', target: 'client' });
  for (const parsed of authUrls) {
    for (const scope of stringList(parsed.search.get('scope') ?? parsed.search.get('scopes') ?? ''))
      allScopes.push({ scope, location: 'scope', target: 'authorization_url' });
  }
  const rotationEnabled = client?.refreshRotation === true;
  const consentEnabled = client?.consent === true;
  for (const entry of allScopes) {
    const lower = entry.scope.toLowerCase();
    if (isAdminScope(entry.scope)) {
      const scope = hasUrlCredentials(entry.scope) ? '[redacted]' : entry.scope;
      add('OA010', `overly broad scope "${scope}" grants wildcard or admin authority`, entry.target, entry.location);
    } else if (lower === 'offline_access' && !(consentEnabled && rotationEnabled)) {
      add('OA010', 'offline_access is requested without explicit consent and refresh-token rotation', entry.target, entry.location);
    }
  }

  // ---- OA011 secrets in URL query -----------------------------------------
  for (const parsed of authUrls) {
    if (parsed.url.username || parsed.url.password)
      add('OA011', 'authorization URL contains userinfo', 'authorization_url', 'userinfo');
    const foundKeys: string[] = [];
    for (const key of parsed.search.keys()) {
      if (SENSITIVE_QUERY_KEYS.has(key.toLowerCase())) foundKeys.push(key.toLowerCase());
    }
    for (const key of parsed.hash.keys()) {
      if (SENSITIVE_QUERY_KEYS.has(key.toLowerCase())) foundKeys.push(key.toLowerCase());
    }
    if (foundKeys.length) {
      add(
        'OA011',
        `authorization URL carries sensitive parameter(s) in the query string: ${[...new Set(foundKeys)].join(', ')}`,
        'authorization_url',
        'query',
      );
    }
  }
  if (client) {
    const flag = firstBoolean(client.raw, [
      'token_in_url',
      'token_in_query',
      'access_token_in_url',
      'access_token_in_query',
      'client_secret_in_url',
    ]);
    if (flag === true) add('OA011', 'client config passes tokens or secrets in URL query parameters', 'client', 'url');
  }

  // ---- OA012 discovery issuer and endpoints --------------------------------
  if (discoveryObj) {
    const issuer = typeof discoveryObj.issuer === 'string' ? discoveryObj.issuer.trim() : '';
    const issuerUrl = endpointUrl(issuer);
    if (!issuer) {
      add('OA012', 'discovery document omits issuer', 'discovery', 'issuer');
    } else {
      if (!issuerUrl) add('OA012', 'discovery issuer is not a valid URL', 'discovery', 'issuer');
      else if (issuerUrl.protocol !== 'https:')
        add('OA012', `discovery issuer is not https: ${publicEndpoint(issuerUrl)}`, 'discovery', 'issuer');
      if (issuerUrl?.username || issuerUrl?.password)
        add('OA012', 'discovery issuer contains userinfo', 'discovery', 'issuer');
      if (client) {
        const expected = firstString(client.raw, ['issuer', 'expected_issuer', 'expectedIssuer']);
        if (expected && expected !== issuer) {
          add('OA012', 'discovery issuer does not match configured issuer', 'discovery', 'issuer');
        }
      }
    }
    const issuerOrigin = issuerUrl?.origin;
    for (const key of DISCOVERY_ENDPOINT_KEYS) {
      const value = discoveryObj[key];
      if (value === undefined || value === null || value === '') continue;
      const parsedUrl = endpointUrl(value);
      if (!parsedUrl) {
        add('OA012', `discovery ${key} is not a valid URL`, 'discovery', key);
        continue;
      }
      if (parsedUrl.username || parsedUrl.password)
        add('OA012', `discovery ${key} contains userinfo`, 'discovery', key);
      if (parsedUrl.protocol !== 'https:') {
        add('OA012', `discovery ${key} uses insecure http://: ${publicEndpoint(parsedUrl)}`, 'discovery', key);
      }
      if (
        issuerOrigin &&
        parsedUrl.origin !== issuerOrigin &&
        (key === 'authorization_endpoint' || key === 'token_endpoint')
      ) {
        add('OA012', `discovery ${key} origin (${parsedUrl.origin}) does not match issuer origin (${issuerOrigin})`, 'discovery', key);
      }
    }
  }

  // ---- OA013 ID token signing algorithms -----------------------------------
  const algSources: { values: string[]; location: string; target: AuditTarget }[] = [];
  if (discoveryObj && discoveryObj.id_token_signing_alg_values_supported !== undefined) {
    algSources.push({
      values: stringList(discoveryObj.id_token_signing_alg_values_supported),
      location: 'id_token_signing_alg_values_supported',
      target: 'discovery',
    });
  }
  if (client) {
    const rawAlgs =
      client.raw.id_token_signing_alg ??
      client.raw.id_token_signing_algs ??
      client.raw.id_token_signing_alg_values_supported ??
      client.raw.signing_algorithms;
    if (rawAlgs !== undefined) {
      algSources.push({
        values: stringList(rawAlgs),
        location: 'id_token_signing_alg_values_supported',
        target: 'client',
      });
    }
  }
  for (const source of algSources) {
    const algs = source.values;
    if (algs.some((alg) => alg.toLowerCase() === 'none'))
      add('OA013', 'ID token signing algorithms include "none"', source.target, source.location);
    const symmetric = algs.filter((alg) => SYMMETRIC_ALG.test(alg));
    const asymmetric = algs.filter((alg) => ASYMMETRIC_ALG.test(alg));
    if (symmetric.length && asymmetric.length) {
      add(
        'OA013',
        `ID token signing algorithms mix symmetric (${symmetric.join(', ')}) and asymmetric (${asymmetric.join(', ')}) keys`,
        source.target,
        source.location,
      );
    }
  }

  // ---- OA014 refresh-token rotation and session TTL ------------------------
  if (client && client.kind === 'public') {
    const scopesHaveOffline = allScopes.some((s) => s.scope.toLowerCase() === 'offline_access');
    const wantsRefresh =
      client.grantTypes.includes('refresh_token') ||
      scopesHaveOffline ||
      client.refreshRotation === false;
    if (wantsRefresh && client.refreshRotation !== true) {
      add('OA014', 'public client issues refresh tokens without refresh-token rotation', 'client', 'refresh_token_rotation');
    }
    const sessionTtl = firstNumber(client.raw, [
      'session_ttl_seconds',
      'session_ttl',
      'sessionTtl',
      'session_lifetime',
      'session_lifetime_seconds',
      'max_age',
      'maxAge',
    ]);
    if (sessionTtl !== undefined && sessionTtl > 86_400) {
      add('OA014', `public client session TTL is ${sessionTtl}s (exceeds 24 hours)`, 'client', 'session_ttl_seconds');
    }
    const accessTtl = firstNumber(client.raw, [
      'access_token_ttl',
      'access_token_ttl_seconds',
      'access_token_lifetime',
      'accessTokenLifetime',
      'token_ttl',
      'token_lifetime',
      'token_lifetime_seconds',
      'id_token_ttl',
      'expires_in',
      'expiresIn',
    ]);
    if (accessTtl !== undefined && accessTtl > 86_400) {
      add('OA014', `public client token TTL is ${accessTtl}s (exceeds 24 hours)`, 'client', 'access_token_ttl');
    }
    const refreshTtl = firstNumber(client.raw, [
      'refresh_token_ttl',
      'refresh_token_ttl_seconds',
      'refresh_token_lifetime',
      'refreshTokenLifetime',
    ]);
    if (refreshTtl !== undefined && refreshTtl > 2_592_000) {
      add('OA014', `public client refresh-token TTL is ${refreshTtl}s (exceeds 30 days)`, 'client', 'refresh_token_ttl');
    }
  }

  // ---- Build report --------------------------------------------------------
  const findings: Finding[] = [];
  for (const id of RULE_IDS) {
    const list = issues.get(id);
    if (!list || !list.length) continue;
    list.sort((a, b) => targetOrder(a.target) - targetOrder(b.target));
    const primary = list[0];
    const message = list.map((item) => item.note).join('; ');
    findings.push(
      buildFinding(id, primary.target, message, file, primary.location),
    );
  }
  const byRule: Partial<Record<RuleId, number>> = {};
  for (const finding of findings) byRule[finding.rule] = (byRule[finding.rule] ?? 0) + 1;
  const summary: ReportSummary = {
    total: findings.length,
    critical: findings.filter((f) => f.severity === 'critical').length,
    high: findings.filter((f) => f.severity === 'high').length,
    medium: findings.filter((f) => f.severity === 'medium').length,
    low: findings.filter((f) => f.severity === 'low').length,
    rules: findings.map((f) => f.rule),
  };

  const hardenedConfig = !client && discoveryObj
    ? hardenedDiscoveryConfig(discoveryObj)
    : hardenedClientConfig(client, authUrls, discoveryObj, safeRedirects);
  const hardenedAuthorizationUrl = hardenedAuthUrl(authUrls, hardenedConfig, discoveryObj);

  return {
    product: 'oauthlint',
    filename: file,
    scanned: {
      client: Boolean(configObj),
      discovery: Boolean(discoveryObj),
      authorizationUrl: authUrls.length > 0,
    },
    findings,
    byRule,
    summary,
    hardenedConfig,
    hardenedAuthorizationUrl,
    errors,
  };
}

export function auditClientConfig(
  config: unknown,
  options: { filename?: string; authorizationUrl?: unknown; discovery?: unknown } = {},
): Report {
  return auditRaw({
    filename: options.filename ?? 'oauth-client.json',
    config,
    ...(options.authorizationUrl !== undefined ? { authorizationUrl: options.authorizationUrl } : {}),
    ...(options.discovery !== undefined ? { discovery: options.discovery } : {}),
  });
}

export function auditDiscovery(
  discovery: unknown,
  options: { filename?: string; issuer?: string } = {},
): Report {
  return auditRaw({
    filename: options.filename ?? 'openid-configuration.json',
    discovery,
    ...(options.issuer ? { config: { issuer: options.issuer } } : {}),
  });
}

export function auditAuthorizationUrl(
  authorizationUrl: string,
  options: { filename?: string; config?: unknown; discovery?: unknown } = {},
): Report {
  return auditRaw({
    filename: options.filename ?? 'authorization-url.txt',
    authorizationUrl,
    ...(options.config !== undefined ? { config: options.config } : {}),
    ...(options.discovery !== undefined ? { discovery: options.discovery } : {}),
  });
}
