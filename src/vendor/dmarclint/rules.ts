export const levels = ['info', 'low', 'medium', 'high', 'critical'] as const
export type Severity = typeof levels[number]
export type Rule = { id: string; slug: string; title: string; severity: Severity; detail: string; fix: string; example: string; replacement: string }
const weak = 'MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDSe7kqAv/mClFvaqpZN/Qyj2SpLqWSAWliCRKME4SUei2n6TnI9XScN4Um6rssNB4+clvYTMnRZerNvPGORRqJxq6ifMV0rIphoTq4FK9xVJX5BxTtCUZGzmxZ1ApQNG9g0lWQK4xMLiM5GODaqXPMwbOuJ/lXQfFwiolJ9EL0lwIDAQAB'
const includes = Array.from({ length: 12 }, (_, i) => `include:mail${i + 1}.example.net`).join(' ')
const spf = '@ IN TXT "v=spf1 include:mail1.example.net -all"'
const policy = '_dmarc IN TXT "v=DMARC1; p=reject; sp=reject; pct=100; rua=mailto:reports@example.com; adkim=s; aspf=s"'
const key = `s1._domainkey IN TXT "v=DKIM1; k=rsa; p=${weak}"`
const transport = '_mta-sts IN TXT "v=STSv1; id=2026121701"\n_smtp._tls IN TXT "v=TLSRPTv1; rua=mailto:tls@example.com"'
const split = `@ IN TXT ("v=spf1 ${includes.slice(0, includes.indexOf('include:mail7'))}"\n "${includes.slice(includes.indexOf('include:mail7'))} -all")`
function rule(id: string, slug: string, severity: Severity, title: string, detail: string, fix: string, example: string, replacement: string): Rule {
  return { id, slug: `${id.toLowerCase()}-${slug}`, severity, title, detail, fix, example, replacement }
}
export const rules = [
  rule('DM001','spf-plus-all','critical','SPF authorizes everyone','An unqualified all or +all gives every sending IP a pass. An aligned envelope sender can bypass DMARC.','Keep only approved senders, then terminate with -all.', '@ TXT "v=spf1 +all"', spf),
  rule('DM002','spf-neutral','high','SPF has no decisive fallback','A neutral ?all or falling off the end gives no assertion about other sources. A redirect delegates the fallback.','After validating all mail streams, end with -all.', '@ TXT "v=spf1 mx ?all"', '@ TXT "v=spf1 mx -all"'),
  rule('DM003','spf-lookup-limit','critical','SPF exceeds 10 DNS lookups','RFC 7208 allows ten evaluated DNS-querying terms across an SPF evaluation. The eleventh can return permerror.','Remove stale includes and consolidate sending services. Budget for nested policies too.', `@ TXT "v=spf1 ${includes} -all"`, spf),
  rule('DM004','spf-ptr','medium','Deprecated SPF ptr','Reverse and forward validation is costly and unreliable. ptr also spends a lookup.','Replace ptr with approved IP ranges or a maintained include.', '@ TXT "v=spf1 ptr -all"', spf),
  rule('DM005','duplicate-spf','critical','Duplicate SPF records','Multiple SPF policies at one owner cause permerror. Splitting one TXT into character strings is different.','Merge authorized mechanisms into one TXT record with one terminal all.', '@ TXT "v=spf1 a -all"\n@ TXT "v=spf1 mx -all"','@ TXT "v=spf1 a mx -all"'),
  rule('DM006','spf-string-length','high','SPF string exceeds 255 octets','DNS encodes each TXT character-string with a one-byte length. One long string may fail publication.','Split into adjacent quoted chunks in one TXT, preserving spaces. Also check the lookup budget.', `@ TXT "v=spf1 ${includes} -all"`, split),
  rule('DM007','dmarc-enforcement','high','DMARC enforcement missing','Without a valid enforcement policy, receivers have no request to quarantine or reject unaligned messages.','Monitor reports, align legitimate sources, then stage quarantine and reject.', '_dmarc TXT "v=DMARC1; p=none; rua=mailto:reports@example.com"', policy),
  rule('DM008','dmarc-subdomains','high','Subdomains are monitoring only','sp=none overrides the parent policy for subdomains without their own DMARC record.','Set sp=reject after inventorying sending subdomains.', '_dmarc TXT "v=DMARC1; p=reject; sp=none"', policy),
  rule('DM009','dmarc-percentage','medium','DMARC enforcement is sampled','Receivers honoring pct may apply a weaker disposition to the remaining mail.','Complete rollout with pct=100 or omit the tag.', '_dmarc TXT "v=DMARC1; p=quarantine; pct=10"', policy),
  rule('DM010','dmarc-rua','medium','Invalid or missing aggregate reporting','A missing or malformed aggregate destination makes alignment failures harder to track.','Use a monitored mailto: URI for each destination. Authorize external report domains.', '_dmarc TXT "v=DMARC1; p=reject; rua=reports.example.com"', policy),
  rule('DM011','dmarc-alignment','low','Relaxed DMARC alignment','Relaxed alignment accepts organizational-domain matches. High-trust domains may need exact matches.','For high-trust senders, verify exact domain matches before setting adkim=s and aspf=s.', '_dmarc TXT "v=DMARC1; p=reject; adkim=r; aspf=r"', policy),
  rule('DM012','dkim-weak-key','high','Weak DKIM RSA key','The published public modulus is shorter than 2048 bits. Encoding length alone does not measure key strength.','Generate a new 2048-bit or stronger RSA key at the signer, publish its public key under a fresh selector, rotate signing, then retire the old key.', key, 'openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out s2.pem\nopenssl pkey -in s2.pem -pubout -outform DER | openssl base64 -A'),
  rule('DM013','dkim-testing','medium','DKIM testing flag enabled','t=y signals testing. Receivers may disregard failures for this key.','Remove y from t= after verifying production signatures. Keep other flags.', key.replace('k=rsa;', 'k=rsa; t=y;'), key),
  rule('DM014','mta-sts-tls-rpt','medium','Transport policy incomplete','MTA-STS advertises an HTTPS policy for inbound TLS. TLS-RPT provides delivery failure reports.','Serve a valid policy at https://mta-sts.example.com/.well-known/mta-sts.txt before publishing its ID. Add a TLS report mailbox.', spf, transport)
]
export const demo = `$ORIGIN example.com.\n@ 300 IN TXT "v=spf1 ${includes} ptr +all"\n_dmarc IN TXT "v=DMARC1; p=none; pct=10; rua=reports.example.com"\n${key}`
