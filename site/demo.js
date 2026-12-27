'use strict'
// The control page as a demo. It asks its questions as always, but the answers come from here:
// stored ones for an invented shop, and the real result on RealVuln. Nothing leaves the browser.
{
  const FOLDER = '/home/me/paper-shop'
  const FOLDERS = { '/home/me': ['paper-shop'], [FOLDER]: ['shop', 'templates'], [FOLDER + '/shop']: [], [FOLDER + '/templates']: [] }
  const NAMES = { open: 'To check', real: 'Real', reported: 'Reported', fixed: 'Fixed', known: 'Known already', dismissed: 'Not a flaw' }
  const web = window.fetch.bind(window), read = name => web(name).then(answer => answer.json())
  const stored = Promise.all([read('demo.json'), read('realvuln.json')]).then(([demo, { run, test }]) => {
    demo.state.tests = [test]
    demo.runs[run.id] = run
    demo.state.runs.push(run)
    demo.steps = Object.values(demo.entries).find(e => e.state === 'open').steps
    return demo
  })
  const now = () => new Date().toISOString(), copy = value => JSON.parse(JSON.stringify(value))
  const refuse = text => { throw new Error(text) }
  const REAL = 'The real program does this. It is not part of the demo.'

  // --- a check that only looks as if it ran: [seconds, stage, how many of its steps] -------------

  const COURSE = { scan: [[1.5, 'inventory']], review: [[1, 'inventory'], [2, 'choice'], [8, 'review', 10], [1, 'adjudication'], [1.5, 'comparison'], [5, 'judge', 6], [1, 'reporting']] }

  function start(demo, kind, body) {
    if (body.folder.replace(/\/$/, '') !== FOLDER) refuse(`The demo has only one project: ${FOLDER}`)
    const like = Object.values(demo.runs).find(run => run.kind === kind && !run.choices.opinionFor)
    const run = { ...copy(like), id: 'demo-' + Date.now(), status: 'running', createdAt: now(), startedAt: now(), endedAt: null, numbers: null, report: null, like: like.id }
    if (kind === 'review') Object.assign(run, { reviewer: body.reviewer, judge: body.judge, choices: { ...run.choices, files: body.files, large: body.large, hunt: body.hunt } })
    demo.runs[run.id] = run
    demo.state.runs.unshift(run)
    return { id: run.id }
  }

  function follow(demo) {
    for (const run of demo.state.runs.filter(run => run.like && run.status === 'running')) {
      let left = (Date.now() - new Date(run.startedAt)) / 1000
      const at = COURSE[run.kind].find(([seconds]) => (left -= seconds) < 0)
      if (at) {
        const [seconds, stage, steps] = at, done = steps && `${Math.floor(steps * (seconds + left) / seconds)} of ${steps}`
        run.steps = { now: stage, reviewed: stage === 'review' ? done : null, judged: stage === 'judge' ? done : null }
        continue
      }
      const { numbers, report } = copy(demo.runs[run.like])
      if (run.kind === 'review' && !run.judge) { report.judge = null; for (const finding of report.findings) finding.judge = null }
      Object.assign(run, { status: 'finished', endedAt: now(), numbers, report, steps: null })
    }
  }

  // --- the answers -----------------------------------------------------------------------------

  const short = entry => ({ id: entry.id, project: entry.project, repository: entry.repository, run: entry.run, state: entry.state, foundAt: entry.foundAt, title: entry.finding.title, severity: entry.finding.severity, file: entry.finding.file, line: entry.finding.line, judge: entry.finding.judge?.verdict, opinions: entry.opinions.map(({ model, verdict }) => ({ model, verdict })) })

  const WAYS = [
    [/^state$/, demo => { follow(demo); return demo.state }],
    [/^origin/, () => ({ repository: null })],
    [/^folders\?path=(.*)$/, (demo, _, path) => {
      path = decodeURIComponent(path).replace(/\/$/, '') in FOLDERS ? decodeURIComponent(path).replace(/\/$/, '') : '/home/me'
      return { path, parent: path === '/home/me' ? null : path.replace(/\/[^/]*$/, ''), folders: FOLDERS[path] }
    }],
    [/^start\/(scan|review)$/, (demo, body, kind) => start(demo, kind, body)],
    [/^start\/test$/, () => refuse('A test takes minutes and asks a real AI model. In the demo you can only look at the result of one, under Results.')],
    [/^runs\/([^/]+)\/log$/, (demo, _, id) => ({ text: demo.output[id] ?? demo.output[demo.runs[id].like] ?? 'The log is not part of the demo.' })],
    [/^runs\/[^/]+\/case/, () => refuse('The single reports are not part of the demo. They are in the pull request to RealVuln.')],
    [/^runs\/([^/]+)\/(stop|continue|rename|remove)$/, (demo, body, id, what) => {
      const run = demo.runs[id]
      if (what === 'stop') Object.assign(run, { status: 'stopped', note: 'You stopped it.' })
      if (what === 'continue') Object.assign(run, { status: 'running', note: null, startedAt: now() })
      if (what === 'rename') run.title = body.title
      if (what === 'remove') demo.state.runs = demo.state.runs.filter(other => other !== run)
      return {}
    }],
    [/^runs\/([^/]+)$/, (demo, _, id) => { follow(demo); return demo.runs[id] ?? refuse('There is no such run.') }],
    [/^log\/add$/, (demo, body) => {
      const run = demo.runs[body.run], finding = run.report.findings.find(f => f.id === body.finding)
      const entry = { id: 'demo-' + Date.now(), project: run.title, repository: null, commit: null, run: run.id, state: 'open', foundAt: now(), seenAt: now(), finding, notes: [], known: null, opinions: [], judgedBy: null, checks: { limits: [] }, steps: demo.steps, ready: false }
      entry.seenAt = entry.foundAt
      demo.entries[entry.id] = entry
      demo.state.log.unshift(short(entry))
      return { id: entry.id }
    }],
    [/^log\/([^/]+)\/update$/, (demo, { state, note }, id) => {
      const entry = demo.entries[id], move = state && state !== entry.state && `${NAMES[entry.state]} → ${NAMES[state]}`
      const text = [move, note.trim()].filter(Boolean).join(': ')
      if (move) entry.state = state
      if (text) entry.notes.push({ at: now(), text })
      Object.assign(demo.state.log.find(e => e.id === id), short(entry))
      return {}
    }],
    [/^log\/opinion$/, () => refuse('The real program sends the finding to the AI that you choose. In the demo the findings in the log have a second opinion already.')],
    [/^log\/[^/]+\/(check|current)$/, () => refuse('The real program keeps this step, or checks it. The demo only shows how it looks.')],
    [/^log\/prepare$/, () => refuse('The real program asks GitHub here. This shop is invented, so there is nothing to ask.')],
    [/^log\/[^/]+\/compare$/, () => refuse('The real program asks GitHub here. This shop is invented, so there is nothing to ask.')],
    [/^log\/([^/]+)$/, (demo, _, id) => demo.entries[id] ?? refuse('There is no such finding.')],
  ]

  window.fetch = async (address, options) => {
    const demo = await stored, path = String(address).replace('/api/', ''), body = options?.body && JSON.parse(options.body)
    try {
      for (const [way, answer] of WAYS) {
        const found = path.match(way)
        if (found) return Response.json(answer(demo, body, ...found.slice(1)))
      }
      return refuse(REAL)
    } catch (e) { return Response.json({ error: e.message }, { status: 400 }) }
  }

  // --- what stands around it -------------------------------------------------------------------

  const say = text => {
    document.getElementById('said')?.remove()
    const box = document.createElement('p')
    Object.assign(box, { id: 'said', className: 'note', textContent: text })
    box.setAttribute('role', 'status')
    document.body.append(box)
    setTimeout(() => box.remove(), 5000)
  }
  addEventListener('click', async event => {
    const link = event.target.closest?.('a[href^="/api/"]')
    if (!link) return
    event.preventDefault()
    const draft = (await stored).drafts[link.getAttribute('href').match(/^\/api\/log\/([^/]+)\/report$/)?.[1]]
    if (!draft) return say(REAL)
    const file = document.createElement('a')
    file.href = URL.createObjectURL(new Blob([draft], { type: 'text/markdown' }))
    file.download = 'report.md'
    file.click()
    setTimeout(() => URL.revokeObjectURL(file.href), 1000)
  }, true)
  addEventListener('DOMContentLoaded', () => {
    const bar = document.createElement('div')
    bar.id = 'demo'
    bar.innerHTML = '<span><strong>Demo.</strong> The shop and its flaws are invented, the result on RealVuln is real. Nothing you do here is sent anywhere.</span> <a href="../">About WaySafe</a>'
    document.body.prepend(bar)
    const style = document.createElement('style')
    style.textContent = '#demo{display:flex;flex-wrap:wrap;gap:4px 16px;justify-content:space-between;padding:9px 20px;background:var(--accent-soft);border-bottom:1px solid var(--line)}#said{position:fixed;left:50%;bottom:24px;transform:translateX(-50%);max-width:min(480px,calc(100vw - 32px));box-shadow:0 6px 24px rgba(0,0,0,.25);z-index:9}'
    document.head.append(style)
    // The project is filled in, because there is only this one.
    new MutationObserver(() => {
      const folder = document.querySelector('main input[placeholder="/home/me/project"]')
      if (folder && !folder.dataset.demo && location.hash.startsWith('#/check')) { folder.dataset.demo = 'yes'; folder.value = FOLDER }
    }).observe(document.getElementById('app'), { childList: true, subtree: true })
  })
}
