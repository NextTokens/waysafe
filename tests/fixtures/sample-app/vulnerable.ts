import { exec } from 'node:child_process'
import { readFile } from 'node:fs/promises'

export async function commandRoute(req: { query: { command: string } }) {
  const command = req.query.command
  exec(command)
}

export async function fileRoute(req: { params: { name: string } }) {
  const requested = req.params.name
  return await readFile(requested, 'utf8')
}

export function safeConstant() {
  exec('git status --short')
}
