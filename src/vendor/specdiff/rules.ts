import { object } from './parser.ts';

export type Severity = 'BREAKING' | 'RISKY' | 'COMPATIBLE';
export const rules = {
  SD001: ['BREAKING', 'Path removed', 'Move clients to a supported endpoint before upgrading.'],
  SD002: ['BREAKING', 'Operation removed', 'Replace calls to this HTTP method.'],
  SD003: ['BREAKING', 'Required parameter added', 'Send the named parameter on every request.'],
  SD004: ['BREAKING', 'Required request field added', 'Populate this field in request builders and fixtures.'],
  SD005: ['BREAKING', 'Request body now required', 'Send a body even when using defaults.'],
  SD006: ['BREAKING', 'Response field removed', 'Stop reading this field or provide a fallback.'],
  SD007: ['BREAKING', 'Response status removed', 'Revise status dispatch and retry logic.'],
  SD008: ['BREAKING', 'Request type changed', 'Update serialization to send the new type.'],
  SD009: ['BREAKING', 'Response type changed', 'Update decoders and regenerate response models.'],
  SD010: ['BREAKING', 'Request constraint tightened', 'Validate outgoing values against the new constraint.'],
  SD011: ['BREAKING', 'Request enum narrowed', 'Replace unsupported values before sending.'],
  SD012: ['RISKY', 'Response enum expanded', 'Add a default branch for unfamiliar values.'],
  SD013: ['BREAKING', 'Security requirements changed', 'Update credentials and request the required scopes.'],
  SD014: ['BREAKING', 'Media type removed', 'Change Content-Type or Accept and update the codec.'],
  SD015: ['RISKY', 'Deprecated', 'Plan migration before the next removal.'],
  SD016: ['COMPATIBLE', 'Operation added', 'Opt in to the new operation when needed.'],
  SD017: ['COMPATIBLE', 'Field or parameter added', 'Existing calls can continue without using it.'],
  SD018: ['COMPATIBLE', 'Contract extended', 'Review the additional supported values or representations.'],
  SD019: ['RISKY', 'Request input removed', 'Stop sending the obsolete input and verify server defaults.'],
  SD020: ['BREAKING', 'Response field no longer guaranteed', 'Handle missing values when decoding responses.'],
  SD021: ['RISKY', 'Response constraint changed', 'Check validation rules and assumptions about returned values.'],
  SD022: ['RISKY', 'Response status added', 'Handle this status explicitly or add a fallback.'],
  SD023: ['RISKY', 'Operation identifier changed', 'Check generated SDK method names.'],
  SD024: ['RISKY', 'Schema composition changed', 'Check generated variants and discriminator handling.'],
  SD025: ['COMPATIBLE', 'Metadata changed', 'Refresh API documentation.'],
  SD026: ['RISKY', 'Format changed', 'Check format-specific parsing and serialization.'],
  SD027: ['BREAKING', 'Security scheme changed', 'Reconfigure the authentication client for the updated scheme.'],
  SD028: ['COMPATIBLE', 'Response guarantee strengthened', 'Existing decoders can continue using the previous contract.'],
} as const;
export type Rule = keyof typeof rules;
export type Policy = Partial<Record<Rule, Severity>>;
export function policy(input: unknown): Policy {
  const doc = object(input);
  const overrides = object(doc.rules ?? doc);
  for (const [id, severity] of Object.entries(overrides)) {
    if (!Object.hasOwn(rules, id) || !['BREAKING', 'RISKY', 'COMPATIBLE'].includes(String(severity)) || typeof severity !== 'string') throw new Error('Invalid rule or policy severity');
  }
  return overrides as Policy;
}
