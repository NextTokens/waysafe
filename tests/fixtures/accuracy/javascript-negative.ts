// Accuracy corpus: negative cases (safe lookalikes). This file must produce
// zero findings.
import { exec } from 'node:child_process'
import { readFile } from 'node:fs/promises'

export function constantCommand() {
  exec('git status --short')
}

export function constantMentioningSourceShape() {
  // Constant string whose text mentions a request object; not attacker input.
  exec('echo "req.body.cmd is not a source"')
}

export function regexExec(req: { query: { id: string } }) {
  const pattern = /x/
  return pattern.exec(req.query.id)
}

export function parameterizedSql(db: { query: (sql: string, params: unknown[]) => void }, req: { query: { id: string } }) {
  db.query('SELECT * FROM users WHERE id = ?', [req.query.id])
}

export function nonDatabaseQueryObject(cache: { query: (k: string) => string }, req: { query: { key: string } }) {
  return cache.query(req.query.key)
}

export function numericCastIntoExec(req: { query: { x: string } }) {
  // Numeric casts are safe for every sink family.
  exec(String(parseInt(req.query.x, 10)))
}

export function parseIntIntoSql(db: { query: (sql: string) => void }, req: { query: { lim: string } }) {
  db.query('SELECT * FROM t LIMIT ' + parseInt(req.query.lim, 10))
}

export function constantPath(path: { join: (...p: string[]) => string }) {
  readFile(path.join(__dirname, 'static', 'fixed.txt'), 'utf8')
}

export function spawnFixedBinarySafeArgs(
  req: { query: { dir: string } },
  cp: { spawn: (bin: string, args: string[]) => void },
) {
  // Fixed executable with argument array and shell: false is safe.
  cp.spawn('ls', [req.query.dir])
}

export function exhaustiveBranchOverwrite(req: { query: { cmd: string } }, flag: boolean) {
  let cmd = req.query.cmd
  if (flag) {
    cmd = 'status'
  } else {
    cmd = 'version'
  }
  exec(cmd)
}
