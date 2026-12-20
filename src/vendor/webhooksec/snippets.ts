/** Shared by the copyable report patches and the individual rule examples. */
export const standardKey = `const rawSecret = process.env.WEBHOOK_SECRET;
  if (!rawSecret) return res.sendStatus(500);
  const prefixed = rawSecret.startsWith('whsec_');
  const key = prefixed ? Buffer.from(rawSecret.slice(6), 'base64') : Buffer.from(rawSecret, 'utf8');
  if (!key.length || (prefixed && key.toString('base64') !== rawSecret.slice(6))) return res.sendStatus(500);`;

export const githubDelivery = `const eventId = req.get('X-GitHub-Delivery');
  if (!eventId) return res.sendStatus(400);`;

export function stripeVerification(checkTolerance: boolean): string {
  const tolerance = checkTolerance
    ? `\n  if (Math.abs(Math.floor(Date.now() / 1000) - Number(timestamp)) > 300) return res.sendStatus(401);`
    : '';
  return `const parts = (req.get('stripe-signature') ?? '').split(',').map(part => part.trim());
  const timestamp = parts.find(part => part.startsWith('t='))?.slice(2) ?? '';
  if (!/^\\d{1,12}$/.test(timestamp)) return res.sendStatus(400);${tolerance}
  const secret = process.env.STRIPE_WEBHOOK_SECRET;
  if (!secret) return res.sendStatus(500);
  const expected = crypto.createHmac('sha256', secret).update(timestamp + '.').update(req.body).digest('hex');
  const expectedBytes = Buffer.from(expected);
  const valid = parts.some(part => {
    if (!part.startsWith('v1=')) return false;
    const bytes = Buffer.from(part.slice(3).toLowerCase());
    return bytes.length === expectedBytes.length && crypto.timingSafeEqual(bytes, expectedBytes);
  });
  if (!valid) return res.sendStatus(401);`;
}
