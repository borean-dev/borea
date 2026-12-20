export const severities = ['critical', 'high', 'medium', 'low'] as const
export type Severity = (typeof severities)[number]
function rule(
  id: string,
  slug: string,
  severity: Severity,
  title: string,
  description: string,
  remedy: string,
  example: string,
) {
  return { id, slug, severity, title, description, remedy, example }
}
export const rules = [
  rule(
    'NG001',
    'alias-traversal',
    'critical',
    'Off-by-slash alias traversal',
    'A prefix without a final slash can match a sibling path. Nginx appends the unmatched suffix to the alias directory.',
    'End both directory prefixes with a slash. Check clients that use the old bare path.',
    'location /static { alias /var/www/static/; }',
  ),
  rule(
    'NG002',
    'header-inheritance',
    'high',
    'Security headers lost to inheritance',
    'A local add_header list replaces the inherited list, so a cache header can silently drop HSTS or CSP.',
    'Repeat the missing security directives at the child level, including their always flags.',
    'add_header Strict-Transport-Security "max-age=31536000" always;\nadd_header Content-Security-Policy "default-src \'self\'" always;\nlocation /assets/ { add_header Cache-Control public; }',
  ),
  rule(
    'NG003',
    'uri-crlf',
    'high',
    'Decoded URI in response header',
    'Nginx normalizes $uri and $document_uri. Decoded control characters may enter a redirect or response header.',
    'Use the original escaped $request_uri. It includes the query string; review rewrite and argument handling.',
    'return 301 https://$host$uri;',
  ),
  rule(
    'NG004',
    'proxy-ssrf',
    'critical',
    'Client-controlled proxy destination',
    'Request data in the proxy authority can route traffic to unintended services.',
    'Pin a trusted upstream. Replace the suggested loopback address with your actual backend.',
    'location / { proxy_pass http://$http_host; }',
  ),
  rule(
    'NG005',
    'tls-protocols',
    'high',
    'Obsolete TLS protocols',
    'SSL and TLS versions before 1.2 lack modern transport protections.',
    'Offer TLS 1.2 and 1.3 on the default server as well as named hosts.',
    'ssl_protocols TLSv1 TLSv1.1 TLSv1.2;',
  ),
  rule(
    'NG006',
    'tls-ciphers',
    'high',
    'Weak TLS cipher selection',
    'The cipher list permits obsolete encryption, anonymous authentication or null encryption.',
    'Use authenticated forward-secret suites. Check compatibility against the linked OpenSSL version.',
    'ssl_ciphers HIGH:RC4:3DES:MD5;',
  ),
  rule(
    'NG007',
    'server-tokens',
    'low',
    'Nginx version disclosure',
    'Default error pages and response headers can disclose the Nginx version.',
    'Set server_tokens off and keep the server patched.',
    'server_tokens on;',
  ),
  rule(
    'NG008',
    'autoindex',
    'medium',
    'Directory listing enabled',
    'Directories without an index file can expose a list of downloadable files.',
    'Disable automatic directory indexes unless publication is intentional.',
    'location /downloads/ { autoindex on; }',
  ),
  rule(
    'NG009',
    'merge-slashes',
    'high',
    'Slash normalization disabled',
    'Repeated path separators can cause access checks and upstream routing to disagree.',
    'Enable slash merging and verify paths with encoded identifiers.',
    'merge_slashes off;',
  ),
  rule(
    'NG010',
    'proxy-trust',
    'high',
    'Untrusted request identity',
    'Clients can supply forwarding headers and omit or forge Referer. Neither proves identity.',
    'Overwrite client IP headers with $remote_addr, configure trusted hops explicitly, and use authentication rather than Referer for access control.',
    'location / { proxy_set_header X-Real-IP $http_x_forwarded_for; proxy_pass http://backend; }',
  ),
  rule(
    'NG011',
    'upstream-headers',
    'medium',
    'Upstream technology exposed',
    'An upstream X-Powered-By response header can disclose implementation details.',
    'Hide X-Powered-By at the proxy boundary.',
    'location / { proxy_set_header X-Real-IP $remote_addr; proxy_pass http://backend; }',
  ),
  rule(
    'NG012',
    'body-size',
    'medium',
    'No explicit request body limit',
    'The default is 1m, but an implicit or unlimited policy can drift across deployments and increase resource use.',
    'Set an explicit client_max_body_size and tune upload endpoints separately.',
    'location /upload/ { client_max_body_size 0; }',
  ),
  rule(
    'NG013',
    'location-if',
    'high',
    'Unsafe routing inside location if',
    'Conditional proxying or file selection can switch the active location configuration unexpectedly.',
    'Move routing to a separate location or map. The suggested replacement denies the conditional branch until you review it.',
    'location / { if ($arg_preview) { proxy_pass http://preview; } }',
  ),
  rule(
    'NG014',
    'rate-limit',
    'medium',
    'Sensitive route without rate limit',
    'Authentication and API routes need both a shared rate zone and an applied request limit.',
    'Define a per-address zone in http and apply it at the location. Tune the burst for legitimate clients.',
    'location /login { return 200; }',
  ),
]
export const rulePath = (r: (typeof rules)[number]) => `/rules/${r.id.toLowerCase()}-${r.slug}`
export function sample(r: (typeof rules)[number]) {
  const body = [
    r.id !== 'NG007' && 'server_tokens off;',
    r.id !== 'NG012' && 'client_max_body_size 1m;',
    r.example,
  ]
    .filter(Boolean)
    .join('\n')
  return `events {}\nhttp {\n    server {\n        ${body.replaceAll('\n', '\n        ')}\n    }\n}\n`
}
export const demo = `events {}
http {
    server {
        listen 443 ssl;
        server_name app.example.com;
        ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
        ssl_ciphers HIGH:RC4:MD5;
        server_tokens on;
        merge_slashes off;

        add_header Strict-Transport-Security "max-age=31536000" always;
        add_header Content-Security-Policy "default-src 'self'" always;

        location /static { alias /var/www/static/; }
        location /downloads/ {
            autoindex on;
            add_header Cache-Control public;
        }
        location /api/ {
            proxy_set_header X-Real-IP $http_x_forwarded_for;
            proxy_pass http://$http_host;
        }
        location /old/ {
            return 301 https://$host$uri;
        }
    }
}
`
