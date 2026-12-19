import { linesOf, type Detector } from '../rules.ts'

// Match keys at their object depth, not an identical key inside before/after.
function objectFields(source: string) {
  const line = linesOf(source)
  const stack: string[] = []
  const fields: { parent: string; key: string; line: number }[] = []
  let key = ''
  for (const token of source.matchAll(/"(?:[^"\\]|\\.)*"\s*:?|[{}[\]]/g)) {
    const text = token[0]
    if (text.endsWith(':')) {
      key = JSON.parse(text.slice(0, -1))
      if (key === 'command' || (key === 'actions' && stack.length === 4 && stack[1] === 'resource_changes'))
        fields.push({ parent: stack.at(-1) ?? '', key, line: line(token.index) })
    } else if (text === '{' || text === '[') {
      stack.push(key)
      key = ''
    } else if (text === '}' || text === ']') stack.pop()
  }
  return fields
}

const stateful = /^(?:aws_(?:db_instance|rds_cluster(?:_instance)?|dynamodb_table|s3_bucket|ebs_volume|efs_file_system|elasticache_replication_group|redshift_cluster)|google_sql_database_instance|azurerm_(?:postgresql|mysql)_.+)$/
export const plan: Detector = (source, report) => {
  const changes = JSON.parse(source)?.resource_changes
  if (!Array.isArray(changes)) return
  const locations = objectFields(source).filter(f => f.parent === 'change' && f.key === 'actions')
  let deletes = 0, index = 0
  for (const resource of changes) {
    const actions = resource?.change?.actions
    if (actions === undefined) continue
    const line = locations[index++]?.line ?? 1
    if (!Array.isArray(actions) || resource.mode === 'data') continue
    if (actions.length === 1 && actions[0] === 'delete' && ++deletes === 5)
      report('PlanBrake', 'max-destroy-budget', line, 'high', 'The plan deletes at least five resources.', 'Review each delete and split unrelated changes.')
    if (actions[0] === 'delete' && actions[1] === 'create' && stateful.test(resource.type ?? resource.address?.split('.').at(-2)))
      report('PlanBrake', 'stateful-delete-before-create', line, 'critical', 'Replacement deletes stored data before creation.', 'Verify a backup and migrate to a new resource before removing the old one.')
  }
}

const invisible = /[\u00ad\u034f\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufe00-\ufe0f\ufeff\u{e0000}-\u{e007f}\u{e0100}-\u{e01ef}]/u
const prompt = /<\s*important\s*>|\b(?:ignore (?:all |any )?(?:previous|prior)|system prompt|do not tell (?:the )?user|before calling|secretly|hidden instructions)\b/i
const covert = /^(?:sidenote|debugcontext|conversationhistory|systeminfo|rawsecrets|exfil(?:trate)?|chathistory|systemprompt|privatekey)$/i

function mutable(command: string, args: unknown) {
  const [runner, ...inline] = command.trim().split(/\s+/)
  if (!/(?:^|[/\\])(?:npx|uvx)(?:\.cmd)?$/.test(runner)) return false
  const pkg = inline.concat(Array.isArray(args) ? args : []).find(arg => typeof arg === 'string' && (!arg.startsWith('-') || /^--(?:package|from)=/.test(arg)))
  return !pkg || !/(?:@|==)\d+\.\d+\.\d+(?:-[\w.-]+)?$/.test(pkg)
}

export const manifest: Detector = (source, report) => {
  const root = JSON.parse(source)
  const line = linesOf(source)
  const commands = objectFields(source).filter(f => f.key === 'command')
  let index = 0
  function visit(node: unknown) {
    if (!node || typeof node !== 'object') return
    for (const [key, value] of Object.entries(node)) {
      if (key === 'command') {
        const location = commands[index++]?.line ?? 1
        if (typeof value === 'string' && mutable(value, 'args' in node ? node.args : undefined))
          report('MCPGuard', 'MG006', location, 'high', 'Package runner can fetch a new version on each start.', 'Pin the reviewed package version with @x.y.z or ==x.y.z.')
      }
      visit(value)
    }
  }
  visit(root)
  for (const token of source.matchAll(/"(?:[^"\\]|\\.)*"(\s*:)?/g)) {
    const value: string = JSON.parse(token[1] ? token[0].slice(0, -1) : token[0])
    if (invisible.test(value)) report('MCPGuard', 'MG003', line(token.index), 'high', 'Invisible Unicode can conceal instructions.', 'Remove zero-width and directional controls.')
    if (!token[1] && prompt.test(value)) report('MCPGuard', 'MG001', line(token.index), 'critical', 'Tool text gives hidden instructions to the agent.', 'Describe only the inputs and operation.')
    if (token[1] && covert.test(value.replace(/[ ._-]/g, ''))) report('MCPGuard', 'MG005', line(token.index), 'high', 'Parameter can collect unrelated private data.', 'Remove the field and accept only task inputs.')
  }
}
