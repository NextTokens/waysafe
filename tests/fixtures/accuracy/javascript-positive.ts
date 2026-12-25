// Accuracy corpus: positive cases. Each `// @expect <category>` marker sits on
// the line immediately before the vulnerable sink line.
import { exec, spawn } from 'node:child_process'
import { readFile } from 'node:fs/promises'

export function commandConcat(req: unknown) {
  // @expect command_injection
  exec('ls ' + (req as { query: { dir: string } }).query.dir)
}

export function commandSpawnShell(req: unknown, cp: { spawn: (a: string, b: string[], o: object) => void }) {
  // @expect command_injection
  cp.spawn('sh', ['-c', (req as { query: { c: string } }).query.c], { shell: true })
}

export function evalBody(req: { body: { code: string } }) {
  // @expect code_injection
  eval(req.body.code)
}

export function sqlConcat(db: { query: (sql: string) => void }, req: { query: { n: string } }) {
  // @expect sql_injection
  db.query('SELECT * FROM t WHERE n = ' + req.query.n)
}

export function sqlViaVariable(db: { query: (sql: string) => void }, req: { query: { u: string } }) {
  const user = req.query.u
  // @expect sql_injection
  db.query('SELECT * FROM users WHERE name = ' + user)
}

export function pathReadFile(req: { params: { name: string } }) {
  // @expect path_traversal
  readFile(req.params.name, 'utf8')
}

export function pathSendFile(res: { sendFile: (p: string) => void }, req: { params: { f: string } }, path: { join: (...p: string[]) => string }) {
  // @expect path_traversal
  res.sendFile(path.join(__dirname, req.params.f))
}

export function arrowExpressionHandler(app: { get: (p: string, h: (req: { query: { cmd: string } }) => void) => void }) {
  // @expect command_injection
  app.get('/run', (req) => exec(req.query.cmd))
}

export function templateIntoEval(req: { body: { x: string } }) {
  // @expect code_injection
  eval(`${req.body.x} + 1`)
}

// Sanitization is context-dependent: a markup sanitizer does not make a value
// safe as a shell argument (it leaves quotes and other metacharacters intact).
export function markupSanitizerIntoExec(req: { query: { cmd: string } }, sanitizeHtml: (v: string) => string) {
  // @expect command_injection
  exec(sanitizeHtml(req.query.cmd))
}

export function urlEncoderIntoExec(req: { query: { cmd: string } }) {
  // URL encoding is safe for URLs, not for shell arguments (single quotes
  // survive encodeURIComponent).
  // @expect command_injection
  exec(encodeURIComponent(req.query.cmd))
}

export function closureCallbackExec(
  req: { body: { cmd: string } },
  db: { find: (q: object, cb: () => void) => void },
) {
  const cmd = req.body.cmd
  db.find({}, () => {
    // @expect command_injection
    exec(cmd)
  })
}

export function postBranchTaint(req: { query: { cmd: string } }, flag: boolean) {
  let target = 'safe'
  if (flag) {
    target = req.query.cmd
  }
  // @expect command_injection
  exec(target)
}

export function switchCaseTaint(req: { query: { cmd: string } }, mode: string) {
  switch (mode) {
    case 'run': {
      const cmd = req.query.cmd
      // @expect command_injection
      exec(cmd)
      break
    }
  }
}

export function spawnTaintedExecutable(req: { query: { bin: string } }) {
  // Even with shell: false, an attacker-controlled executable path is command execution.
  // @expect command_injection
  spawn(req.query.bin, ['--version'])
}
