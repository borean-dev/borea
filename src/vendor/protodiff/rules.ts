export const rules = {
  PD001: [
    'Message removed',
    'Keep the message until imports, stored payloads and generated clients have migrated.',
  ],
  PD002: [
    'Field removed without reservation',
    'Reserve the old number and name inside the original message. Never recycle a deleted tag.',
  ],
  PD003: [
    'Field tag reused',
    'Restore the original field. Assign the new meaning a fresh number and migrate readers first.',
  ],
  PD004: [
    'Field type changed',
    'Add a new tag and dual-write during migration. Equal wire types alone do not guarantee the same interpretation.',
  ],
  PD005: [
    'Cardinality changed',
    'Keep presence and repetition stable. A singular reader may discard all but the final value.',
  ],
  PD006: [
    'Oneof membership changed',
    'Use a new field instead. Setting another member of the union can silently clear the original value.',
  ],
  PD007: [
    'Enum value removed or renumbered',
    'Keep the original name and integer as a deprecated value until old readers and stored data are gone.',
  ],
  PD008: [
    'Service removed',
    'Maintain the old gRPC service path as a forwarding endpoint through the migration.',
  ],
  PD009: ['RPC removed', 'Deprecate the method and drain old callers before retiring its route.'],
  PD010: [
    'RPC signature changed',
    'Expose a new method for changes to the request, response or streaming direction.',
  ],
  PD011: [
    'Package renamed',
    'Publish a parallel versioned package. A package rename changes fully qualified gRPC routes.',
  ],
  PD012: [
    'JSON field name changed',
    'Pin json_name to the previous JSON spelling to preserve gateway and REST clients.',
  ],
  PD013: [
    'Reservation lost or violated',
    'Restore every reserved number and name. Move conflicting new fields to unused tags and names.',
  ],
  PD014: [
    'Required field added',
    'Use optional presence and enforce application-level validation only after old writers upgrade.',
  ],
  PD015: [
    'Map type changed',
    'Create a new map field and migrate entries explicitly. Encoded keys and values have independent types.',
  ],
} as const;
export type Rule = keyof typeof rules;
export const codes = Object.keys(rules) as Rule[];
