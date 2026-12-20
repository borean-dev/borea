// Pure TypeScript Dockerfile parser. No runtime dependencies.

export interface Instruction {
  command: string;
  args: string;
  line: number;
  raw: string;
}

export interface Stage {
  index: number;
  from: string;
  alias?: string;
  line: number;
  instructions: Instruction[];
  user?: { value: string; line: number };
}

export interface Dockerfile {
  instructions: Instruction[];
  stages: Stage[];
}

export function parseFrom(args: string): { image: string; alias?: string } {
  const parts = args.trim().split(/\s+/).filter(Boolean);
  let image = '';
  let alias: string | undefined;
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i];
    if (part.startsWith('--')) {
      if (part === '--platform' && i + 1 < parts.length && !parts[i + 1].includes('=')) i++;
      continue;
    }
    if (!image) {
      image = part;
      continue;
    }
    if (part.toLowerCase() === 'as' && i + 1 < parts.length) {
      alias = parts[i + 1];
      break;
    }
  }
  return { image, alias };
}

export function parseDockerfile(input: string): Dockerfile {
  const lines = input.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n').split('\n');
  const instructions: Instruction[] = [];
  let i = 0;
  while (i < lines.length) {
    const startLine = i + 1;
    let raw = lines[i];
    i++;
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    // Join continuation lines ending with a backslash.
    while (/\\\s*$/.test(raw) && i < lines.length) {
      raw = raw.replace(/\\\s*$/, ' ') + lines[i].trim();
      i++;
    }
    const cleaned = raw.trim();
    if (!cleaned || cleaned.startsWith('#')) continue;
    const match = /^([A-Za-z]+)(?:\s+([\s\S]*))?$/.exec(cleaned);
    if (!match) continue;
    const command = match[1].toUpperCase();
    const args = (match[2] ?? '').trim();
    instructions.push({ command, args, line: startLine, raw: cleaned });
  }
  const stages: Stage[] = [];
  let current: Stage | undefined;
  for (const inst of instructions) {
    if (inst.command === 'FROM') {
      const parsed = parseFrom(inst.args);
      current = { index: stages.length, from: parsed.image, alias: parsed.alias, line: inst.line, instructions: [] };
      stages.push(current);
      continue;
    }
    if (!current) {
      current = { index: stages.length, from: 'scratch', line: inst.line, instructions: [] };
      stages.push(current);
    }
    current.instructions.push(inst);
    if (inst.command === 'USER') {
      current.user = { value: inst.args.trim(), line: inst.line };
    }
  }
  // Select an effective USER per stage, inheriting from a named parent stage.
  for (const stage of stages) {
    if (!stage.user) {
      const parent = stages.find((s) => s !== stage && s.alias && s.alias.toLowerCase() === stage.from.toLowerCase());
      if (parent?.user) stage.user = parent.user;
    }
  }
  return { instructions, stages };
}

export interface EnvPair {
  key: string;
  value: string;
  line: number;
  instruction: 'ENV' | 'ARG';
}

function splitQuoted(input: string): string[] {
  const out: string[] = [];
  let current = '';
  let quote = '';
  for (let i = 0; i < input.length; i++) {
    const c = input[i];
    if (quote) {
      if (c === '\\' && quote === '"' && i + 1 < input.length) {
        current += input[++i];
      } else if (c === quote) quote = '';
      else current += c;
    } else if (c === '"' || c === "'") quote = c;
    else if (/\s/.test(c)) {
      if (current) {
        out.push(current);
        current = '';
      }
    } else current += c;
  }
  if (current) out.push(current);
  return out;
}

export function parseEnvArgs(inst: Instruction): EnvPair[] {
  const args = inst.args.trim();
  if (!args) return [];
  const pairs: EnvPair[] = [];
  if (inst.command === 'ENV') {
    // Modern KEY=value form vs legacy `ENV KEY value`.
    const firstEq = args.indexOf('=');
    const firstSpace = args.search(/\s/);
    if (firstEq >= 0 && (firstSpace < 0 || firstEq < firstSpace)) {
      for (const token of splitQuoted(args)) {
        const eq = token.indexOf('=');
        if (eq > 0) pairs.push({ key: token.slice(0, eq), value: token.slice(eq + 1), line: inst.line, instruction: 'ENV' });
      }
    } else if (firstSpace > 0) {
      pairs.push({ key: args.slice(0, firstSpace), value: args.slice(firstSpace + 1).trim(), line: inst.line, instruction: 'ENV' });
    }
  } else if (inst.command === 'ARG') {
    for (const token of splitQuoted(args)) {
      const eq = token.indexOf('=');
      if (eq > 0) pairs.push({ key: token.slice(0, eq), value: token.slice(eq + 1), line: inst.line, instruction: 'ARG' });
      else if (token) pairs.push({ key: token, value: '', line: inst.line, instruction: 'ARG' });
    }
  }
  return pairs;
}

export function parseImageRef(ref: string): { image: string; tag?: string; digest?: string; pinned: boolean; mutable: boolean } {
  const trimmed = ref.trim();
  const at = trimmed.indexOf('@');
  if (at > 0) {
    const digest = trimmed.slice(at + 1);
    return {
      image: trimmed.slice(0, at),
      tag: undefined,
      digest,
      pinned: /^sha256:[a-f0-9]{64}$/i.test(digest),
      mutable: !/^sha256:[a-f0-9]{64}$/i.test(digest),
    };
  }
  const slash = trimmed.lastIndexOf('/');
  const colon = trimmed.lastIndexOf(':');
  if (colon > slash) {
    const tag = trimmed.slice(colon + 1);
    return {
      image: trimmed.slice(0, colon),
      tag,
      pinned: tag.length > 0 && tag.toLowerCase() !== 'latest',
      mutable: tag.length === 0 || tag.toLowerCase() === 'latest',
    };
  }
  return { image: trimmed, tag: undefined, pinned: false, mutable: true };
}
