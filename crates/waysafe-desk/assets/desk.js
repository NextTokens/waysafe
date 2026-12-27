'use strict'
// All text from reports, models and projects goes in as text, never as HTML.

const app = document.getElementById('app')
const shared = document.getElementById('shared')
const data = shared && JSON.parse(shared.textContent)
let state = null, sheet = null
const open = new Set()

// --- small helpers ---------------------------------------------------------------------------

function h(tag, facts, ...inside) {
  const [name, ...classes] = tag.split('.')
  const el = document.createElement(name || 'div')
  if (classes.length) el.className = classes.join(' ')
  for (const [key, value] of Object.entries(facts ?? {})) {
    if (value === undefined || value === null || value === false) continue
    if (key.startsWith('on')) el.addEventListener(key.slice(2), value)
    else if (key === 'hint') hint(el, value)
    else if (key in el && typeof value !== 'string') el[key] = value
    else el.setAttribute(key, value === true ? '' : value)
  }
  el.append(...inside.flat(9).filter(x => x !== null && x !== undefined && x !== false).map(x => x instanceof Node ? x : String(x)))
  return el
}

function hint(el, text) {
  const box = document.getElementById('hint')
  const show = e => {
    box.textContent = text; box.hidden = false
    const at = el.getBoundingClientRect(), x = e.clientX ?? at.left + at.width / 2
    box.style.left = Math.max(8, Math.min(x - box.offsetWidth / 2, innerWidth - box.offsetWidth - 8)) + 'px'
    box.style.top = (at.top > box.offsetHeight + 12 ? at.top - box.offsetHeight - 8 : at.bottom + 8) + 'px'
  }
  el.tabIndex = 0
  el.setAttribute('aria-label', text)
  for (const on of ['pointermove', 'focus']) el.addEventListener(on, show)
  for (const off of ['pointerleave', 'blur']) el.addEventListener(off, () => { box.hidden = true })
}

async function ask(path, body) {
  const answer = await fetch('/api/' + path, body && { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) })
  if (answer.status === 401) { location.reload(); throw new Error('Locked.') }
  const value = await answer.json()
  if (!answer.ok) throw new Error(value.error ?? 'That did not work.')
  return value
}

const percent = x => Math.round(100 * x) + '%'
const many = (n, one, more = one + 's') => `${number(n)} ${n === 1 ? one : more}`
const number = n => Number(n ?? 0).toLocaleString('en-US')
const tokens = n => n >= 1e6 ? `${(n / 1e6).toFixed(n < 1e7 ? 1 : 0)} million` : n >= 1000 ? `${number(Math.round(n / 1000))},000` : number(n)
const dollars = x => typeof x !== 'number' ? null : x > 0 && x < 0.01 ? 'less than $0.01' : '$' + x.toFixed(2)
const time = s => s < 90 ? `${Math.round(s)} s` : s < 5400 ? `${Math.round(s / 60)} min` : `${(s / 3600).toFixed(1)} h`
const date = text => text ? new Date(text).toLocaleString('en-GB', { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }) : ''
const link = path => '#/' + path
const go = path => { location.hash = '#/' + path }
const alpha = id => id.split(':')[0]

const WEAK = { 15: 'Settings from outside', 20: 'Unchecked input', 22: 'Files outside a folder', 59: 'Files through links', 74: 'Injection', 77: 'Running commands', 78: 'Running commands', 79: 'Script in web pages', 88: 'Options in commands', 89: 'Database queries', 90: 'Directory queries', 93: 'Line breaks in headers', 94: 'Running code', 116: 'Missing escaping', 117: 'Forged log lines', 131: 'Wrong buffer size', 190: 'Numbers that overflow', 200: 'Leaking information', 248: 'Crash by an error', 284: 'Access control', 285: 'Missing rights check', 287: 'Weak login', 290: 'Forged identity', 306: 'Missing login', 323: 'Reused secret number', 327: 'Weak encryption', 328: 'Weak hash', 330: 'Guessable numbers', 345: 'Unchecked origin of data', 347: 'Unchecked signature', 352: 'Requests from other sites', 384: 'Session theft', 400: 'Using up resources', 407: 'Slow on certain input', 409: 'Unpacking bombs', 434: 'Upload of files', 436: 'Read in two ways', 444: 'Smuggled requests', 501: 'Mixed trust', 502: 'Unsafe loading of data', 522: 'Exposed passwords', 532: 'Secrets in logs', 601: 'Redirect elsewhere', 611: 'Outside parts in XML', 614: 'Unprotected cookies', 636: 'Open on failure', 639: "Other people's data", 643: 'XPath queries', 674: 'Endless nesting', 696: 'Wrong order of steps', 754: 'Unchecked failure', 770: 'Using up resources', 789: 'Using up memory', 862: 'Missing rights check', 863: 'Wrong rights check', 915: 'Changing hidden fields', 918: 'Internal addresses', 943: 'Database queries', 1321: 'Changing prototypes', 1333: 'Slow patterns' }
function weakness(cwes) {
  const known = (cwes ?? []).find(c => WEAK[c.slice(4)])
  return [known ? WEAK[known.slice(4)] : null, h('div.small.quiet', {}, (cwes ?? []).join(', '))]
}

const STATUS = {
  waiting: ['', '◌', 'Waiting'], running: ['busy', '●', 'Running'], finished: ['good', '✓', 'Finished'],
  stopped: ['warn', '❙❙', 'Stopped'], failed: ['bad', '✕', 'Failed'],
}
function tag(kind, icon, text) { return h('span.tag' + (kind ? '.' + kind : ''), {}, h('span', { 'aria-hidden': 'true' }, icon), text) }
const statusTag = run => tag(...(STATUS[run.status] ?? STATUS.stopped))

function modelName(who) {
  if (!who?.model) return null
  if (who.label) return who.label
  const known = state?.connections.flatMap(c => c.models).find(m => m.name === who.model)
  return known?.label || who.model
}

function bar(share) {
  const fill = h('i'); fill.style.width = percent(Math.min(1, share))
  return h('div.bar', {}, fill)
}

/** Runs an action, shows what went wrong next to the button. */
function button(text, facts, action) {
  const el = h('button', { type: 'button', ...facts, onclick: async () => {
    el.disabled = true
    el.parentElement?.querySelector('.note.bad')?.remove()
    try { await action() } catch (e) { el.parentElement?.append(h('p.note.bad', { role: 'alert' }, e.message)) } finally { el.disabled = false }
  } }, text)
  if (facts?.look) el.classList.add(facts.look)
  return el
}

// --- numbers of a run ------------------------------------------------------------------------

const isReal = run => run.numbers?.kind === 'realvuln'
const found = run => run.numbers?.measures?.find(m => m.id === 'found' && m.total) ?? run.numbers?.measures?.[0]

function shortResult(run) {
  if (run.kind === 'test') {
    const m = found(run), score = run.numbers?.score?.all
    if (score) return h('div.mini', { hint: `Score (F3): ${score.f3} of 100` }, bar(score.f3 / 100), h('span', {}, `F3 ${Math.round(score.f3)}`))
    if (!m) return h('span.quiet', {}, 'No result yet')
    return h('div.mini', { hint: `${m.label}: ${m.good} of ${m.total}` }, bar(m.good / m.total), h('span', {}, percent(m.good / m.total)))
  }
  const n = run.numbers
  if (!n) return h('span.quiet', {}, 'No report yet')
  return n.main ? `${many(n.main, 'main finding')}, ${n.all} in all` : many(n.all, 'finding')
}

function runTable(runs, choose) {
  const row = run => h('tr', {},
    choose && h('td', {}, run.kind === 'test' && run.numbers?.done && !isReal(run) ? h('input', { type: 'checkbox', checked: choose.has(run.id), 'aria-label': `Choose ${run.title}`, onchange: e => choose.toggle(run.id, e.target.checked) }) : null),
    h('td.name', {}, h('a', { href: link('run/' + run.id) }, run.title), h('div.small.quiet', {}, run.choices?.opinionFor ? 'Second opinion' : { test: 'Test', review: 'Review', scan: 'Scan without AI' }[run.kind], run.numbers?.projects ? `, ${many(run.numbers.projects, 'project')}` : '')),
    h('td', {}, modelName(run.reviewer) ?? 'None'),
    h('td', {}, shortResult(run)),
    h('td', {}, statusTag(run)),
    h('td.small.quiet', {}, date(run.createdAt)))
  return h('div.scroll', {}, h('table', {}, h('thead', {}, h('tr', {}, choose && h('th', {}, h('span', { hint: 'Choose two or more tests to compare them' }, '⇄')), ...['Name', 'Model', 'Result', 'State', 'Started'].map(t => h('th', {}, t)))), h('tbody', {}, runs.map(row))))
}

function progress(run) {
  const n = run.numbers ?? {}
  if (run.status === 'waiting') return h('p.quiet', {}, 'Waits until the run before it has ended.')
  if (run.kind === 'test') {
    const { done = 0, total = 0 } = n
    const passed = (Date.now() - new Date(run.startedAt)) / 1000
    return h('div.stack', {}, bar(total ? done / total : 0),
      h('p.quiet.small', {}, total ? `${done} of ${total} done` : 'Getting ready', n.questions ? `, ${many(n.questions, 'question')} answered` : '', done || n.tokens ? `, ${tokens(n.tokens)} tokens` : '', dollars(n.cost) ? `, ${dollars(n.cost)}` : '', `, ${time(passed)} so far`))
  }
  const words = { inventory: 'Reading the project', research: 'Reading the project', choice: 'Choosing the files to review', review: 'Reviewing', adjudication: 'Checking every quote against the code', comparison: 'Putting the findings in order', judge: 'The judge tries to refute the findings', 'second judge': 'The second judge looks at what the first did not confirm', reporting: 'Writing the report' }
  const now = run.steps?.now, judging = ['judge', 'second judge'].includes(now), at = (judging ? run.steps.judged : run.steps?.reviewed)?.match(/^(\d+) of (\d+)/)
  return h('div.stack', {}, at && bar(at[1] / at[2]), h('p', {}, words[now] ?? 'Getting ready', (judging || now === 'review') && at ? `: ${at[1]} of ${at[2]}` : '', '…'))
}

// --- pages -----------------------------------------------------------------------------------

const PAGES = [['', 'Overview'], ['check', 'Check a project'], ['test', 'Run a test'], ['results', 'Results'], ['log', 'Findings log'], ['models', 'Models and tests']]

function frame(at, ...inside) {
  const busy = state.runs.filter(r => ['running', 'waiting'].includes(r.status)).length
  const here = PAGES.find(([path]) => path === at) ? at : 'results'
  app.replaceChildren(h('div.shell', {},
    h('nav.side', { 'aria-label': 'Main' }, h('div.brand', {}, 'WaySafe'),
      PAGES.map(([path, name]) => h('a', { href: link(path), 'aria-current': path === here ? 'page' : null }, name, path === '' && busy ? h('span.count', { title: 'Running or waiting' }, busy) : null, path === 'log' && toCheck() ? h('span.count', { title: 'To check' }, toCheck()) : null)),
      h('div.foot', {}, h('button.link', { type: 'button', onclick: flip }, 'Light or dark'), h('span.small.quiet', {}, 'Version ' + state.version))),
    h('main', {}, inside)))
}

const toCheck = () => state.log.filter(e => e.state === 'open').length

function flip() {
  const dark = getComputedStyle(document.documentElement).colorScheme.includes('dark')
  document.documentElement.dataset.theme = dark ? 'light' : 'dark'
  try { localStorage.theme = document.documentElement.dataset.theme } catch { /* private window */ }
}

const head = (title, text, ...buttons) => h('header.head', {}, h('div', {}, h('h1', {}, title), text && h('p.quiet', {}, text)), h('div.row.no-print', {}, buttons))

function overview() {
  const active = state.runs.filter(r => ['running', 'waiting'].includes(r.status))
  const latest = state.runs.filter(r => !active.includes(r)).slice(0, 6)
  frame('',
    head('What do you want to do?'),
    !state.connections.length && h('p.note.warn', {}, 'No AI model is set up yet. ', h('a', { href: link('models') }, 'Add one'), ' to review projects and run tests. A quick scan works without one.'),
    h('div.cards', {},
      h('a.card.action', { href: link('check') }, h('h2', {}, 'Check a project'), h('p.quiet', {}, 'Look for security flaws in a folder on this computer.')),
      h('a.card.action', { href: link('test') }, h('h2', {}, 'Run a test'), h('p.quiet', {}, 'Measure how well WaySafe finds known flaws, with the model you choose.')),
      h('a.card.action', { href: link('log') }, h('h2', {}, 'Follow up findings'), h('p.quiet', {}, toCheck() ? `${many(toCheck(), 'finding')} to check.` : 'From the first look to the report to the makers.'))),
    active.length > 0 && h('section.card.stack', {}, h('h2', {}, 'Running now'), active.map(run => h('div.stack', {},
      h('div.row', {}, h('a', { href: link('run/' + run.id) }, h('strong', {}, run.title)), statusTag(run)), progress(run)))),
    latest.length > 0 && h('section.card', {}, h('h2', {}, 'Latest results'), runTable(latest)))
}

// --- choosing a model, a folder --------------------------------------------------------------

function modelChoice(forTest, extra = []) {
  const all = state.connections.flatMap(c => c.models.map(m => ({ c, m })))
  const usable = ({ c }) => c.hasKey && !(forTest && c.byHandOnly)
  const why = ({ c }) => !c.hasKey ? ' (key missing)' : forTest && c.byHandOnly ? ' (only by hand)' : ''
  const select = h('select', {}, extra.map(([value, text]) => h('option', { value }, text)),
    state.connections.map(c => h('optgroup', { label: c.name }, all.filter(x => x.c === c).map(x => h('option', { value: JSON.stringify({ connection: c.id, model: x.m.name }), disabled: !usable(x) }, (x.m.label || x.m.name) + why(x))))))
  const reset = () => { const first = all.find(usable); if (first) select.value = JSON.stringify({ connection: first.c.id, model: first.m.name }); else select.selectedIndex = -1 }
  if (!extra.length) reset()
  const read = () => select.value.startsWith('{') ? JSON.parse(select.value) : select.value
  const facts = () => { const v = read(); return all.find(x => x.c.id === v.connection && x.m.name === v.model) }
  return { select, read, facts, reset }
}
const JUDGES = [['same', 'The same model'], ['none', 'No judge']]
const judgeOf = (choice, reviewer) => ({ same: reviewer, none: null })[choice] ?? (typeof choice === 'object' ? choice : null)

// `written` is the part of the tokens that the model writes, at least and at most.
function spend(amount, facts, written) {
  const prices = [facts?.m.input, facts?.m.output].filter(p => typeof p === 'number')
  return prices.length < 2 ? null : written.map(part => amount * (prices[0] * (1 - part) + prices[1] * part) / 1e6)
}
function range([low, high]) {
  const money = x => x < 0.1 ? 'less than $0.10' : '$' + x.toFixed(x < 10 ? 2 : 0)
  return high < 0.1 ? money(high) : `${money(low)} to ${money(high)}`
}
function cost(amount, facts, written = [0, 1]) { const at = spend(amount, facts, written); return at && range(at) }

function folderField(label, help) {
  const input = h('input', { type: 'text', placeholder: '/home/me/project', spellcheck: 'false' })
  const box = h('dialog', { 'aria-label': 'Choose a folder' })
  async function show(path) {
    const at = await ask('folders?path=' + encodeURIComponent(path))
    const into = name => show(at.path.replace(/\/$/, '') + '/' + name)
    box.replaceChildren(h('h2', {}, 'Choose a folder'), h('p.mono.name', {}, at.path),
      h('div.list', {}, at.parent && h('button', { type: 'button', onclick: () => show(at.parent) }, '↑ One level up'), at.folders.map(f => h('button', { type: 'button', onclick: () => into(f) }, f)), !at.folders.length && h('p.quiet.small', {}, 'No folders in here.')),
      h('div.row', {}, h('button.main', { type: 'button', onclick: () => { input.value = at.path; box.close() } }, 'Use this folder'), h('button', { type: 'button', onclick: () => box.close() }, 'Cancel')))
    if (!box.open) box.showModal()
  }
  const el = h('div.field', {}, h('label', {}, h('span', {}, label), h('div.with', {}, input, button('Browse…', {}, () => show(input.value).catch(() => show(''))))), help && h('p.help', {}, help), box)
  return { el, input }
}

function choices(name, options, chosen) {
  const inputs = options.map(o => h('input', { type: 'radio', name, value: o.value, checked: o.value === chosen, disabled: !!o.off }))
  const el = h('div.choices' + (options.length === 5 ? '.five' : ''), {}, options.map((o, i) => h('label.choice', {}, inputs[i], h('strong', {}, o.title), h('span.help', {}, o.text))))
  return { el, read: () => inputs.find(i => i.checked)?.value }
}

const numberField = (label, value, facts, help) => {
  const input = h('input', { type: 'number', ...facts }); input.value = value ?? ''
  return { input, el: h('label', {}, h('span', {}, label), input, help && h('span.help', {}, help)) }
}

// --- check a project -------------------------------------------------------------------------

const WEAKNESSES = [
  ['Running commands or code', [77, 78, 88, 94, 95]], ['Database queries', [89, 90, 943]], ['Script in web pages (XSS)', [79, 80, 116]],
  ['Reaching files outside a folder', [22, 23, 36, 59]], ['Requests to internal addresses (SSRF)', [918, 611]], ['Login and rights', [284, 285, 287, 290, 306, 639, 862, 863]],
  ['Secrets that leak', [200, 209, 312, 522, 532]], ['Slowing down or crashing', [400, 407, 409, 674, 770, 1333]], ['Unsafe loading of data', [502, 915, 1321]],
]

function check() {
  const folder = folderField('Folder with the source code', 'Only check code that you are allowed to analyse.')
  const depth = choices('depth', [
    { value: 'scan', title: 'Quick scan', text: 'Fixed rules, no AI. Takes seconds and costs nothing. JavaScript, TypeScript and Python.' },
    { value: '15', title: 'Standard', text: 'The AI picks the 15 most likely files and reviews each.' },
    { value: '30', title: 'Thorough', text: 'The same with 30 files. About twice the tokens.' },
    { value: 'all', title: 'Everything', text: 'Every file, every kind of weakness. For small projects.' },
    { value: 'large', title: 'Large project', text: 'Hundreds of files, chosen in rounds, and every finding is judged. If it is stopped, it goes on where it was.' },
  ], state.connections.length ? '15' : 'scan')
  const files = numberField('Files to review', 200, { min: '10', max: '5000', step: '10' }, 'The most likely ones. The AI sees about twice as many and picks from them.')
  const model = modelChoice(false), judge = modelChoice(false, JUDGES), second = modelChoice(false, [['none', 'No second judge']]), judged = h('span.help'), guess = h('p')
  const secondField = h('label', {}, h('span', {}, 'Second judge'), second.select, h('span.help', {}, 'Looks at what the first judge did not confirm. It finds more real flaws, and lets more through that is none. Choose a model of another maker.'))
  const boxes = WEAKNESSES.map(([name, cwes]) => ({ cwes, input: h('input', { type: 'checkbox' }), name }))
  const wish = h('textarea', { placeholder: 'For example: look closely at the upload of files' })
  const limit = numberField('Stop at (million tokens)', '', { min: '0.1', step: '0.1', placeholder: 'No limit' }, 'Leave empty for no limit.')
  const warn = h('p.note.warn', { hidden: true })
  const hunt = h('input', { type: 'checkbox' }), lookup = h('input', { type: 'checkbox' }), project = h('input', { type: 'text', placeholder: 'owner/name', 'aria-label': 'Project on GitHub' })
  const askGitHub = h('div.stack', {}, h('label.check', {}, lookup, 'Also ask GitHub what was fixed in this project before'), project, h('p.help', {}, 'Many new flaws are an old one in a place that its fix did not reach. Only the name of the project is sent.'))
  const deep = h('fieldset.stack', {}, h('legend', {}, 'Unknown flaws'), h('label.check', {}, hunt, 'Look for flaws that nobody has reported yet'),
    h('p.help', {}, 'Two questions for each file instead of one: where can input from outside go wrong, and which place did the existing protection forget? Takes about twice the tokens. New, and not measured yet.'), askGitHub)
  folder.input.addEventListener('change', async () => { if (!project.value) project.value = (await ask('origin?path=' + encodeURIComponent(folder.input.value)).catch(() => ({}))).repository ?? '' })
  const what = h('fieldset', {}, h('legend', {}, 'What to look for'), h('p.help', {}, 'Choose nothing to look for everything.'), h('div.checks', {}, boxes.map(b => h('label.check', {}, b.input, b.name))))
  const ai = h('section.card.stack', {}, h('h2', {}, 'The model'),
    h('div.fields', {}, h('label', {}, h('span', {}, 'Who reviews'), model.select, h('span.help', {}, 'Parts of the source code are sent to this service.')),
      h('label', {}, h('span', {}, 'Who judges'), judge.select, judged), secondField, limit.el), warn)
  const more = h('section.card.stack', {}, deep, what, h('label', {}, h('span', {}, 'Anything to add?'), wish))
  // Measured in a large project with long files, Haiku as reviewer and Sonnet as judge: 28,000
  // tokens for a question about a file, 30,000 for a check, three findings for two questions,
  // four seconds for a question and two for a check. The reviewer wrote 16% of its tokens, the
  // judge 3%. A judge does not confirm about three of four findings.
  const count = () => {
    const n = Number(files.input.value) || 0, who = judgeOf(judge.read(), 'same'), questions = n * (hunt.checked ? 2 : 1), checks = who ? questions * 1.5 : 0, again = who && second.read().connection ? checks * .75 : 0
    const parts = [spend(questions * 28000, model.facts(), [.12, .25]), checks ? spend(checks * 30000, who === 'same' ? model.facts() : judge.facts(), [.02, .1]) : [0, 0], again ? spend(again * 30000, second.facts(), [.02, .1]) : [0, 0]]
    const price = parts.every(Boolean) && range([0, 1].map(i => parts.reduce((sum, part) => sum + part[i], 0)))
    guess.replaceChildren(h('strong', {}, many(n, 'file')), `, about ${tokens(questions * 28000 + (checks + again) * 30000)} tokens${price ? `, ${price}` : ''}, about ${time(questions * 4 + (checks + again) * 2)}. `, h('span.quiet', {}, 'Estimated from a project with long files.'))
  }
  const follow = () => {
    const by = depth.read(); ai.hidden = by === 'scan'; more.hidden = by === 'scan'; what.hidden = deep.hidden = by === 'all'
    askGitHub.hidden = !hunt.checked; project.hidden = !lookup.checked
    files.el.hidden = guess.hidden = by !== 'large'; judged.textContent = `The judge tries to refute ${by === 'large' ? 'every finding' : 'the first findings'}.`; limit.el.querySelector('.help').textContent = (by === 'large' ? 'For reviewer and judges together. ' : '') + 'Leave empty for no limit.'; count()
    secondField.hidden = judge.read() === 'none'
    const c = model.facts()?.c; warn.hidden = !c?.note; warn.textContent = c?.note ?? ''
  }
  for (const el of [depth.el, model.select, judge.select, second.select, hunt, lookup]) el.addEventListener('change', follow)
  files.input.addEventListener('input', count)
  follow()
  frame('check', head('Check a project', 'WaySafe reads the code and changes nothing in it.'),
    h('section.card.stack', {}, folder.el, h('fieldset', {}, h('legend', {}, 'How thorough'), depth.el), files.el), ai, more,
    h('div.card.go', {}, guess, h('p.quiet', {}, 'You can close this page while it runs, but leave WaySafe open.'), button('Start', { look: 'main' }, async () => {
      const by = depth.read(), reviewer = model.read()
      if (!folder.input.value.trim()) throw new Error('Choose a folder first.')
      if (by !== 'scan' && !reviewer.connection) throw new Error('Choose a model first.')
      const run = by === 'scan' ? await ask('start/scan', { folder: folder.input.value })
        : await ask('start/review', { folder: folder.input.value, reviewer, judge: judgeOf(judge.read(), reviewer), secondJudge: judge.read() !== 'none' && second.read().connection ? second.read() : null, files: by === 'all' ? null : Number(by === 'large' ? files.input.value : by) || 200, large: by === 'large',
          cwes: boxes.filter(b => b.input.checked).flatMap(b => b.cwes), wish: wish.value, tokenLimit: limit.input.value ? Math.round(limit.input.value * 1e6) : null,
          hunt: hunt.checked, advisories: hunt.checked && lookup.checked ? project.value : null })
      await refresh(); go('run/' + run.id)
    })))
}

// --- run a test ------------------------------------------------------------------------------

function test() {
  if (!state.tests.length || !state.canTest) {
    return frame('test', head('Run a test'), h('div.card.empty', {}, h('h2', {}, state.canTest ? 'No test is set up yet' : 'The test program is missing'),
      h('p.quiet', {}, state.canTest ? 'Add the folder of a test, such as VLoc Bench.' : 'Build it with cargo build --release and open WaySafe again.'), state.canTest && h('a.button.main', { href: link('models') }, 'Add a test')))
  }
  const set = choices('test', state.tests.map(t => ({ value: t.id, title: t.name, text: t.isThere ? t.about || many(t.cases, 'project') : 'The folder is missing: ' + t.folder, off: !t.isThere })), state.tests.find(t => t.isThere)?.id)
  const model = modelChoice(true), judge = modelChoice(true, JUDGES), judged = h('label', {}, h('span', {}, 'Who judges'), judge.select), warn = h('p.note.warn', { hidden: true })
  const language = h('select', {}), languages = h('label', {}, h('span', {}, 'Language'), language, h('span.help', {}, 'Each language has a ranking of its own.'))
  const extent = choices('extent', [
    { value: 'trial', title: 'Trial', text: 'Only the few projects that WaySafe was improved with. Shows that everything works and what it costs. The score proves little.' },
    { value: 'all', title: 'All projects', text: 'The real run, for a place in the ranking. Do it once, and do not change WaySafe afterwards.' },
  ], 'trial')
  const cases = numberField('How many projects', 1, { min: '1', step: '1' }), files = numberField('Files to review in each', 15, { min: '1', max: '100', step: '1' }, '15 is best tested.')
  const parallel = numberField('At the same time', 4, { min: '1', max: '8', step: '1' }, 'More is faster, if the service allows it.')
  const limit = numberField('Stop at (million tokens)', '', { min: '0.1', step: '0.1', placeholder: 'No limit' }, 'It can end a little above.')
  const fixed = h('input', { type: 'checkbox' })
  const both = h('label.check', {}, fixed, h('span', {}, 'Also check the version after the fix', h('br'), h('span.help', {}, 'Shows how often it still reports something. Doubles time and tokens.')))
  const guess = h('p')
  const chosen = () => state.tests.find(t => t.id === set.read())
  let missing = null
  const fresh = () => {
    const t = chosen(); if (!t) return
    const real = t.kind === 'realvuln', meant = t.reviewer && [...model.select.options].find(o => o.value === JSON.stringify(t.reviewer))
    // Another model in its place could be the wrong one to pay with.
    missing = meant?.disabled ? `This test is meant for ${meant.textContent.replace(/ \(key missing\)$/, '')}. Enter its key under “Models and tests” first.` : null
    if (missing) model.select.selectedIndex = -1
    else if (meant) model.select.value = meant.value
    else if (model.select.selectedIndex < 0) model.reset()
    cases.input.value = t.kind === 'owasp' ? 2 : t.cases; cases.el.firstChild.textContent = t.kind === 'owasp' ? 'Programs of each kind' : `How many projects (of ${t.cases})`
    both.hidden = files.el.hidden = t.kind !== 'vloc'; cases.el.hidden = judged.hidden = real; languages.hidden = extent.el.hidden = !real
    if (real) language.replaceChildren(...t.languages.map(l => h('option', { value: l.id }, `${l.name} (${many(l.projects, 'project')})`)), h('option', { value: '' }, 'All of them'))
    count()
  }
  const count = () => {
    const t = chosen(); if (!t) return
    const note = model.facts() ? model.facts().c.note : missing; warn.hidden = !note; warn.textContent = note ?? ''
    if (t.kind === 'realvuln') {
      const of = l => extent.read() === 'trial' ? l.known : l.projects, sum = f => t.languages.filter(l => !language.value || l.id === language.value).reduce((s, l) => s + of(l) * f(l), 0)
      const amount = sum(l => l.tokens), price = cost(amount, model.facts(), [.25, .45])
      return guess.replaceChildren(h('strong', {}, many(sum(() => 1), 'project')), `, about ${tokens(amount)} tokens${price ? `, ${price}` : ''}, about ${time(sum(l => l.seconds) / Math.max(1, parallel.input.value))}. `, h('span.quiet', {}, 'Estimated from a trial.'))
    }
    const n = t.kind === 'owasp' ? cases.input.value * 28 : Math.min(cases.input.value, t.cases) * (fixed.checked ? 2 : 1), one = state.typical[t.kind]
    const amount = one && n * one.tokens * (t.kind === 'owasp' ? 1 : Math.max(.3, files.input.value / 15)), price = amount && cost(amount, model.facts())
    guess.replaceChildren(h('strong', {}, t.kind === 'owasp' ? `About ${many(n, 'small program')}` : many(n, 'review')),
      one ? `, about ${tokens(amount)} tokens${price ? `, ${price}` : ''}, about ${time(n * one.seconds / Math.max(1, parallel.input.value))}. ` : '. ', one && h('span.quiet', {}, 'Estimated from earlier runs.'))
  }
  set.el.addEventListener('change', fresh)
  for (const el of [cases.input, files.input, parallel.input, fixed, model.select, language, extent.el]) el.addEventListener('input', count)
  fresh()
  frame('test', head('Run a test', 'WaySafe reviews projects whose flaws are known, and you see how many it finds.'),
    h('section.card', {}, h('h2', {}, '1. Which test'), set.el),
    h('section.card.stack', {}, h('h2', {}, '2. Which model'), !model.facts() && !missing && h('p.note.warn', {}, 'No model can be used for tests yet. ', h('a', { href: link('models') }, 'Set one up')),
      h('div.fields', {}, h('label', {}, h('span', {}, 'Who reviews'), model.select), judged), warn),
    h('section.card.stack', {}, h('h2', {}, '3. How much'), extent.el, h('div.fields', {}, languages, cases.el, files.el, parallel.el, limit.el), both),
    h('div.card.go', {}, guess, button('Start the test', { look: 'main' }, async () => {
      const reviewer = model.read()
      if (!reviewer.connection) throw new Error('Choose a model first.')
      const how = chosen().kind === 'realvuln' ? { language: language.value || null, trial: extent.read() === 'trial' }
        : { judge: judgeOf(judge.read(), reviewer), cases: Number(cases.input.value) || 1, files: Number(files.input.value) || 15, fixedToo: fixed.checked }
      const run = await ask('start/test', { test: set.read(), reviewer, ...how, parallel: Number(parallel.input.value) || 1, tokenLimit: limit.input.value ? Math.round(limit.input.value * 1e6) : null })
      await refresh(); go('run/' + run.id)
    })))
}

// --- results ---------------------------------------------------------------------------------

const picked = new Set()
let filter = 'all', search = ''

function results() {
  const compare = h('button.main', { type: 'button', onclick: () => go('compare/' + [...picked].join(',')) })
  const follow = () => { compare.disabled = picked.size < 2; compare.textContent = picked.size < 2 ? 'Compare: choose two tests' : `Compare ${picked.size} tests` }
  const choose = { has: id => picked.has(id), toggle: (id, on) => { on ? picked.add(id) : picked.delete(id); follow() } }
  const list = h('div')
  const draw = () => {
    const runs = state.runs.filter(r => (filter === 'all' || (filter === 'test') === (r.kind === 'test')) && `${r.title} ${modelName(r.reviewer) ?? ''}`.toLowerCase().includes(search.toLowerCase()))
    list.replaceChildren(runs.length ? runTable(runs, choose) : h('div.empty', {}, h('p.quiet', {}, state.runs.length ? 'Nothing matches.' : 'There are no results yet.')))
  }
  const by = h('select', { 'aria-label': 'Which results', onchange: e => { filter = e.target.value; draw() } }, [['all', 'Everything'], ['test', 'Only tests'], ['review', 'Only projects']].map(([v, t]) => h('option', { value: v }, t)))
  by.value = filter
  const find = h('input', { type: 'search', placeholder: 'Search by name or model', 'aria-label': 'Search', oninput: e => { search = e.target.value; draw() } })
  find.value = search
  follow(); draw()
  frame('results', head('Results', null, compare), h('section.card.stack', {}, h('div.with', {}, by, find), list))
}

// --- one run ---------------------------------------------------------------------------------

async function goOn(run) {
  let tokenLimit = null
  if (run.choices?.large && run.tokenLimit) {
    const limit = prompt('Stop at how many million tokens in all, with those already used? Leave empty for no limit.', run.tokenLimit * 2 / 1e6)
    if (limit === null) return
    tokenLimit = limit.trim() ? Math.round(limit * 1e6) : null
    if (Number.isNaN(tokenLimit)) throw new Error('That is not a number.')
  }
  await ask(`runs/${run.id}/continue`, { tokenLimit })
  await refresh()
}

function actions(run) {
  if (data) return []
  const live = ['running', 'waiting'].includes(run.status)
  return [
    live && button('Stop', { look: 'danger' }, async () => { await ask(`runs/${run.id}/stop`, {}); await refresh() }),
    !live && !run.earlier && ['stopped', 'failed'].includes(run.status) && button(run.kind === 'test' || run.choices?.large ? 'Go on' : 'Try again', { look: 'main' }, () => goOn(run)),
    !live && (run.cases?.length || run.report) && h('a.button.main', { href: `/api/runs/${run.id}/share`, download: '' }, 'Save to share'),
    !live && run.report && ['markdown', 'sarif', 'json'].map(f => h('a.button', { href: `/api/runs/${run.id}/report/${f}`, download: '' }, { markdown: 'Markdown', sarif: 'SARIF', json: 'JSON' }[f])),
    !live && button('Rename', {}, async () => { const title = prompt('New name', run.title); if (title) { await ask(`runs/${run.id}/rename`, { title }); await refresh(true) } }),
    !live && button(run.earlier ? 'Hide' : 'Remove', {}, async () => { if (confirm(run.earlier ? 'Hide this result? Its files stay where they are.' : 'Remove this run from the list? Its files are kept in the folder "removed".')) { await ask(`runs/${run.id}/remove`, {}); await refresh(); go('results') } }),
  ]
}

function facts(run) {
  const n = run.numbers ?? {}, by = modelName(run.reviewer), judge = modelName(run.judge), second = modelName(run.secondJudge)
  const who = by && (judge && judge !== by ? `${by}, judge ${judge}` : judge ? `${by} as reviewer and judge` : `${by}, no judge`)
  return [run.choices?.secondOf ? `${by} as second judge` : n.check ? `${judge ?? by} as judge` : isReal(run) ? by : second ? `${who}, second judge ${second}` : who, !n.check && n.files && `${n.files} files each`, date(run.createdAt)].filter(Boolean).join(' · ')
}

function sentence(run) {
  const m = found(run), n = run.numbers
  if (!m) return 'There is no result yet.'
  if (n.check) return `The judge confirmed ${m.good} of ${many(m.total, 'report')} from saved answers, rejected ${n.rejected} and was unsure about ${n.unclear}${n.declined ? ` (${n.declined} of these it declined to check)` : ''}. This is its opinion, not a proof.`
  const text = n.kind === 'owasp' ? `WaySafe found ${m.good} of ${m.total} flaws in small test programs.` : `WaySafe named a right file in ${m.good} of ${many(m.total, 'project')}.`
  return text + (n.guess ? ` Always naming the largest file would be right in ${n.guess.good} of ${n.guess.total}.` : '')
}

function measureTile(m) {
  return h('div.card.tile', {}, h('span.quiet', {}, m.label), h('span.big', {}, m.total ? percent(m.good / m.total) : 'None'), bar(m.total ? m.good / m.total : 0),
    h('span.small.quiet', {}, `${m.good} of ${m.total}.` + (m.id === 'confirmed' ? '' : ` With other projects like these: ${percent(m.low)} to ${percent(m.high)}.`)))
}
const share = (part, rest) => part + rest ? part / (part + rest) : 0

/** A test with RealVuln: its score, its place among the published entries, and each project. */
function realPage(run) {
  const n = run.numbers, s = n.score, all = s?.all, live = ['running', 'waiting'].includes(run.status)
  const left = n.total - n.done, trial = all && !s.fresh
  const own = r => r.rows.find(row => row.own).f3
  return [
    all ? h('p', {}, h('strong', {}, `WaySafe found ${number(all.found)} of ${many(all.found + all.missed, 'known flaw')}, and ${percent(share(all.found, all.wrong))} of its reports are right. `),
        trial ? 'All of these projects were used to improve WaySafe, so the score proves little.' : `Without the projects that were used to improve WaySafe the score is ${s.fresh.f3}.`, left > 0 ? ` ${many(left, 'project')} could not be reviewed and count as missed.` : '')
      : !live && h('p', {}, h('strong', {}, 'There is no score yet. '), n.scoreError ?? `It is made when all projects are done. So far ${n.done} of ${n.total} are.`),
    // While it runs, all of this stands next to the progress.
    !live && n.tokens > 0 && h('div.tiles', {},
      all && h('div.card.tile', {}, h('span.quiet', {}, 'Score (F3)'), h('span.big', {}, all.f3), bar(all.f3 / 100), h('span.small.quiet', {}, 'Of 100. A flaw that is missed counts nine times as much as a wrong report.')),
      all && s.rankings.map(r => h('div.card.tile', {}, h('span.quiet', {}, `Place, ${r.label}`), h('span.big', {}, `${r.place} of ${r.of}`), h('span.small.quiet', {}, `With ${own(r)} points there, if it is handed in.`))),
      plainTile('Tokens', tokens(n.tokens), [dollars(n.cost), many(n.questions, 'question')].filter(Boolean).join(', ')),
      n.declined > 0 && plainTile('Declined', number(n.declined), 'Questions that the model did not want to answer. What it would have found there is missed.')),
    s?.rankings.map(r => ranking(r, all.f3 - own(r) > 1, s.rankingFrom)),
    run.cases.length > 0 && projectTable(run),
  ]
}

function ranking(r, isLower, day) {
  const row = (x, i) => h('tr' + (x.own ? '.own' : ''), {}, h('td.num', {}, i + 1), h('td.name', {}, x.own ? 'WaySafe, this test' : x.name, !x.own && h('div.small.quiet', {}, x.by)), h('td', {}, h('div.mini', {}, bar(x.f3 / 100), h('span', {}, x.f3))))
  return h('section.card.stack', {}, h('h2', {}, `Where it would stand: ${r.label}`),
    h('p.small.quiet', {}, `The ranking of RealVuln from ${new Date(day + 'T12:00').toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric' })}. Nothing has been handed in.`, isLower ? ' The points are lower than the score above, because RealVuln also counts five large projects with secret answers. They are not in this test and count as missed, as they do for most entries.' : ''),
    h('details', { open: true }, h('summary', {}, 'All entries'), h('div.scroll', {}, h('table', {}, h('thead', {}, h('tr', {}, h('th.num', {}, 'Place'), h('th', {}, 'Entry'), h('th', {}, 'Score (F3)'))), h('tbody', {}, r.rows.map(row))))))
}

function projectTable(run) {
  const body = h('tbody')
  const draw = () => body.replaceChildren(...[...run.cases].sort((a, b) => a.finished - b.finished || a.project.localeCompare(b.project)).flatMap(c => {
    const key = run.id + c.id, isOpen = open.has(key), s = c.score
    const row = h('tr' + (isOpen ? '.open' : ''), {},
      h('td.name', {}, h('button.link', { type: 'button', 'aria-expanded': String(isOpen), onclick: () => { isOpen ? open.delete(key) : open.add(key); draw() } }, (isOpen ? '▾ ' : '▸ ') + c.project), h('div.small.quiet', {}, c.language, c.known ? ', used to improve WaySafe' : '', c.declined ? `, ${many(c.declined, 'question')} declined` : '')),
      h('td', {}, !c.finished ? tag('warn', '!', 'Not finished') : s ? `${s.found} of ${s.found + s.missed}` : 'Reviewed'), h('td.num', {}, c.finished ? number(c.reports) : ''), h('td.num.small', {}, tokens(c.tokens)))
    if (!isOpen) return [row]
    const cell = h('td', { colSpan: 4 }, h('p.quiet', {}, 'Loading…'))
    details(run, [c]).then(inside => cell.replaceChildren(...inside), e => cell.replaceChildren(h('p.note.bad', {}, e.message)))
    return [row, h('tr.more', {}, cell)]
  }))
  draw()
  return h('section.card.stack', {}, h('h2', {}, 'Project by project'), h('div.scroll', {}, h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'Project'), h('th', {}, 'Known flaws found'), h('th.num', {}, 'Reports'), h('th.num', {}, 'Tokens'))), body)))
}

const plainTile = (label, value, more) => h('div.card.tile', {}, h('span.quiet', {}, label), h('span.big.mid', {}, value), more && h('span.small.quiet', {}, more))

function outcome(c, isOwasp, isCheck) {
  if (!c.finished) return tag('warn', '!', 'Not finished')
  if (isCheck) return tag(c.confirmed ? 'warn' : '', c.confirmed ? '▲' : '–', `${c.confirmed} of ${c.judged} confirmed`)
  if (isOwasp) return c.right ? tag('good', '✓', c.fixed ? 'Quiet' : 'Found') : tag('bad', '✕', c.fixed ? 'False alarm' : 'Missed')
  return c.fixed ? (c.right ? tag('good', '✓', 'Quiet') : tag('', '!', 'Still reports')) : c.right ? tag('good', '✓', 'Right file') : tag('bad', '✕', c.named.length ? 'Other file' : 'Nothing found')
}

let caseFilter = 'all'
function caseTable(run) {
  const isOwasp = run.numbers.kind === 'owasp', isCheck = run.numbers.check, groups = new Map()
  for (const c of run.cases) { const key = alpha(c.id); groups.set(key, [...groups.get(key) ?? [], c]) }
  const paired = [...groups.values()].some(g => g.length > 1)
  const first = g => g.find(c => !c.fixed) ?? g[0]
  const kinds = { all: ['All', () => true], right: [isCheck ? 'Something confirmed' : 'Right', g => first(g).right], wrong: [isCheck ? 'Nothing confirmed' : 'Wrong', g => first(g).finished && !first(g).right], open: ['Not finished', g => g.some(c => !c.finished)] }
  const body = h('tbody')
  const draw = () => {
    const rows = [...groups.values()].filter(kinds[caseFilter][1]).sort((a, b) => first(a).project.localeCompare(first(b).project))
    body.replaceChildren(...rows.flatMap(g => {
      const c = first(g), key = run.id + alpha(c.id), isOpen = open.has(key)
      const row = h('tr' + (isOpen ? '.open' : ''), {},
        h('td.name', {}, h('button.link', { type: 'button', 'aria-expanded': String(isOpen), onclick: () => { isOpen ? open.delete(key) : open.add(key); draw() } }, (isOpen ? '▾ ' : '▸ ') + c.project), h('div.small.quiet', {}, [c.language, c.severity && `rated ${c.severity}`].filter(Boolean).join(', '))),
        h('td', {}, weakness(c.cwes)), h('td', {}, outcome(c, isOwasp, isCheck)), paired && h('td', {}, g.filter(x => x !== c).map(x => outcome(x, isOwasp))),
        h('td.num.small', {}, tokens(g.reduce((sum, x) => sum + x.tokens, 0))))
      if (!isOpen) return [row]
      const cell = h('td', { colSpan: paired ? 5 : 4 }, h('p.quiet', {}, 'Loading…'))
      details(run, g).then(inside => cell.replaceChildren(...inside), e => cell.replaceChildren(h('p.note.bad', {}, e.message)))
      return [row, h('tr.more', {}, cell)]
    }))
  }
  draw()
  const chips = h('select', { 'aria-label': 'Which projects', onchange: e => { caseFilter = e.target.value; draw() } }, Object.entries(kinds).map(([k, [name, is]]) => h('option', { value: k }, `${name} (${[...groups.values()].filter(is).length})`)))
  chips.value = caseFilter
  return h('section.card.stack', {}, h('div.head', {}, h('h2', {}, isOwasp ? 'Program by program' : 'Project by project'), h('div.no-print', {}, chips)),
    h('div.scroll', {}, h('table', {}, h('thead', {}, h('tr', {}, [isOwasp ? 'Program' : 'Project', 'Weakness', paired ? 'With the flaw' : 'Result', paired && 'After the fix'].filter(Boolean).map(t => h('th', {}, t)), h('th.num', {}, 'Tokens'))), body)))
}

async function details(run, group) {
  const load = c => data ? data.run.opened[c.id] : ask(`runs/${run.id}/case?id=${encodeURIComponent(c.id)}`)
  const loaded = await Promise.all(group.map(load))
  return loaded.map(c => h('div.stack', {},
    group.length > 1 && h('h3', {}, c.fixed ? 'After the fix' : 'With the flaw'),
    c.advisory && !c.fixed && h('p.small', {}, 'Published flaw: ', h('a', { href: 'https://github.com/advisories/' + c.advisory, target: '_blank', rel: 'noreferrer noopener' }, c.advisory)),
    c.expected?.length > 0 && h('p.small.name', {}, 'Files that the fix changed: ', h('span.mono', {}, c.expected.join(', '))),
    !c.finished && h('p.note.warn', {}, 'Not finished: ' + c.why),
    c.findings.length ? c.findings.map(f => finding(f, c.expected?.length > 0, isReal(run) ? null : keep(run.id, f, c.id))) : h('p.quiet', {}, 'Nothing was reported.')))
}

const SEVERITY = { critical: 'bad', high: 'bad', medium: 'warn', low: '', info: '' }
const VERDICT = { confirmed: ['good', '✓', 'Judge agrees'], rejected: ['bad', '✕', 'Judge disagrees'], inconclusive: ['', '?', 'Judge is unsure'] }
const SECOND = { confirmed: ['good', '✓', 'Second judge agrees'], rejected: ['bad', '✕', 'Second judge disagrees'], inconclusive: ['', '?', 'Second judge is unsure'] }
const says = (names, judge) => judge && tag(...(names[judge.verdict] ?? names.inconclusive))

// Puts a finding into the log, or leads to it.
function keep(run, f, c) {
  if (data || f.status === 'rejected') return null
  const box = h('div.row.no-print', {})
  const at = state.log.find(e => e.run === run && e.title === f.title && e.file === f.file && e.line === f.line)
  const show = id => box.replaceChildren(h('a', { href: link('log/' + id) }, 'In the log'))
  if (at) show(at.id)
  else box.append(button('Add to the log', { look: 'link' }, async () => { const { id } = await ask('log/add', { run, case: c, finding: f.id }); await refresh(); show(id) }))
  return box
}

function finding(f, isTest, extra) {
  const place = f.file && (f.line ? `${f.file}:${f.line}` : f.file)
  const quotes = f.evidence.filter(e => e.snippet)
  return h('article.finding', {},
    h('div.stack', {}, h('h3', {}, f.title), h('div.row', {}, f.main && tag('busy', '★', 'Main finding'), tag(SEVERITY[f.severity], '▲', f.severity[0].toUpperCase() + f.severity.slice(1)),
      says(VERDICT, f.judge), says(SECOND, f.secondJudge), f.status === 'rejected' && tag('bad', '✕', 'Quote does not match the code'), isTest && f.expected && tag('good', '✓', 'In a right file'), f.cwe && h('span.small.quiet', {}, f.cwe)),
      place && h('p.mono.name', {}, place)),
    h('details', { open: !!f.main && !isTest }, h('summary', {}, 'What is wrong'),
      h('dl', {}, h('dd', {}, f.what), quotes.length > 0 && h('dd.stack', {}, quotes.map(e => h('div', {}, h('div.small.quiet', {}, `${{ source: 'Comes in', sink: 'Goes wrong' }[e.kind] ?? 'Seen'} at ${e.file}:${e.line}`), h('pre', {}, e.snippet)))),
        f.attack && [h('dt', {}, 'How it could be used'), h('dd', {}, f.attack)], f.fix && [h('dt', {}, 'How to fix it'), h('dd', {}, f.fix)], f.judge && [h('dt', {}, 'What the judge says'), h('dd', {}, f.judge.why)], f.secondJudge && [h('dt', {}, 'What the second judge says'), h('dd', {}, f.secondJudge.why)])), extra)
}

function reviewReport(run) {
  const r = run.report, shown = r.findings.filter(f => f.status !== 'rejected'), main = shown.filter(f => f.main), more = shown.filter(f => !f.main), refused = r.findings.length - shown.length
  const spent = (r.model?.tokens ?? 0) + (r.judge?.tokens ?? 0) + (r.secondJudge?.tokens ?? 0)
  const open = r.judge ? shown.filter(f => f.judge?.verdict !== 'confirmed') : [], agreed = [r.judge && `The judge agreed with ${r.judge.confirmed} of ${r.judge.confirmed + r.judge.rejected + r.judge.inconclusive}`, r.secondJudge && `the second judge with ${r.secondJudge.confirmed} more`]
  return [
    h('div.tiles', {}, plainTile('Findings', number(shown.length), main.length ? `${main.length} of them ${main.length === 1 ? 'is a main finding' : 'are main findings'}` : 'Candidates to look at, not proven flaws'),
      plainTile('Files in the project', number(r.fileCount), run.choices?.opinionFor ? 'Only the places of these findings were read' : r.model?.filesRead ? `${number(r.model.filesRead)} were reviewed` : 'Scanned with fixed rules'), r.model && plainTile('Tokens', tokens(spent), agreed.filter(Boolean).join(', '))),
    !data && run.judge && !r.secondJudge && open.length > 0 && !['running', 'waiting'].includes(run.status) && h('div.card.stack.no-print', {}, h('h2', {}, 'What the judge did not confirm'), h('p.quiet', {}, `These are ${open.length} of ${many(shown.length, 'finding')}. A judge also rejects real flaws, so another AI can look at them. It lets more through as well: in our test it brought back 2 of 4 lost flaws, and said yes to 72 other findings that nobody has checked.`), h('div', {}, button('Ask a second judge', {}, async () => askSecond(run, open.length)))),
    !shown.length && h('div.card.empty', {}, h('h2', {}, 'Nothing was found'), h('p.quiet', {}, 'That does not prove that the project is safe. See below what was not looked at.')),
    main.length > 0 && h('section.stack', {}, h('h2', {}, 'Main findings'), main.map(f => finding(f, false, keep(run.id, f)))),
    more.length > 0 && h('section.stack', {}, h('h2', {}, main.length ? 'Further findings' : 'Findings'), more.map(f => finding(f, false, keep(run.id, f)))),
    h('section.card.stack', {}, h('h2', {}, 'What to know about this result'), (r.reasons.length > 0 || refused > 0) && h('ul', {}, r.reasons.map(t => h('li.name', {}, t)), refused > 0 && h('li', {}, `${many(refused, 'finding')} left out, because the quote was not in the code`)),
      h('details', {}, h('summary', {}, 'Limits'), h('ul', {}, r.limitations.map(t => h('li.name', {}, t))))),
  ]
}

function runPage(run) {
  const n = run.numbers, live = ['running', 'waiting'].includes(run.status), real = isReal(run), done = run.kind === 'test' && n?.done > 0 && !real
  const log = h('pre.log', { hidden: true })
  const inside = [
    h('header.head', {}, h('div', {}, h('div.row', {}, h('h1', {}, run.title), !data && statusTag(run)), h('p.quiet', {}, facts(run))), h('div.row.no-print', {}, actions(run))),
    run.note && !live && h('p.note.' + (run.status === 'failed' ? 'bad' : 'warn'), {}, run.note),
    live && h('section.card', {}, progress(run)),
    done && h('p', {}, h('strong', {}, sentence(run)), n.done < n.total && ` So far ${n.done} of ${n.total} are done.`),
    done && h('div.tiles', {}, n.measures.map(measureTile), plainTile('Tokens', tokens(n.tokens), `${tokens(n.tokens / n.done)} for each`), n.unfinished > 0 && plainTile('Not finished', number(n.unfinished), n.check ? 'Start it again to go on' : 'Counted as wrong')),
    done && caseTable(run),
    real && realPage(run),
    run.report && reviewReport(run),
    !data && !run.earlier && h('details.no-print', { ontoggle: async e => { if (e.target.open) { log.hidden = false; log.textContent = (await ask(`runs/${run.id}/log`)).text || 'Empty.' } } }, h('summary', {}, 'Log'), log),
  ]
  return inside
}

function onlyRun(id) {
  const show = run => frame('results', runPage(run))
  if (sheet?.id === id) show(sheet)
  else frame('results', h('p.quiet', {}, 'Loading…'))
  ask('runs/' + id).then(run => { if (location.hash === '#/run/' + id && JSON.stringify(run) !== JSON.stringify(sheet)) { sheet = run; show(run) } },
    e => frame('results', h('p.note.bad', {}, e.message)))
}

// --- the log ---------------------------------------------------------------------------------

const STATES = { open: ['warn', '?', 'To check'], real: ['busy', '!', 'Real'], proven: ['busy', '★', 'Proven'], reported: ['busy', '→', 'Reported'], fixed: ['good', '✓', 'Fixed'], known: ['', '=', 'Known already'], dismissed: ['', '✕', 'Not a flaw'] }
const stateTag = e => e.ready ? tag('good', '✓', 'Ready to report') : tag(...STATES[e.state])
let logFilter = 'open'

const OPINION = { ...VERDICT, confirmed: ['good', '✓', 'Agrees'], rejected: ['bad', '✕', 'Disagrees'], inconclusive: ['', '?', 'Unsure'], gone: ['warn', '–', 'Code has changed'] }

/** How many of the judges agree. */
function agreement(e) {
  const all = [e.judge, ...e.opinions.map(o => o.verdict)].filter(Boolean), yes = all.filter(v => v === 'confirmed').length
  return all.length ? tag(yes === all.length ? 'good' : yes ? 'warn' : 'bad', yes === all.length ? '✓' : yes ? '?' : '✕', `${yes} of ${all.length}`) : null
}

/** Lets another model judge findings of the log. */
const askAnother = entries => chooseJudge(entries.length, 'Ask another AI', `It judges ${many(entries.length, 'finding')} and tries to refute ${entries.length === 1 ? 'it' : 'them'}. It does not learn what the first judge said. Choose another model than the first judge.`,
  async judge => (await ask('log/opinion', { entries: entries.map(e => e.id), judge })).runs[0])

/** Lets another model look at what the judge of a review has not confirmed. */
const askSecond = (run, n) => chooseJudge(n, 'Ask a second judge', `It judges what the first judge did not confirm (${many(n, 'finding')}), without knowing what that one said. The new result has the opinions of both, and what the second judge confirms goes into the findings log. Choose a model of another maker.`,
  async judge => (await ask('start/second', { run: run.id, judge })).id)

function chooseJudge(n, title, text, start) {
  const model = modelChoice(false), guess = h('p.quiet'), box = h('dialog', { 'aria-label': title })
  const count = () => {
    const facts = model.facts(), price = cost(n * 30000, facts, [.02, .15])
    guess.textContent = facts ? `About ${tokens(n * 30000)} tokens${price ? `, ${price}` : ''}. ${facts.c.note ?? ''}` : 'Choose a model.'
  }
  model.select.addEventListener('change', count); count()
  box.append(h('div.stack', {}, h('h2', {}, title), h('p', {}, text),
    h('label', {}, h('span', {}, 'Who judges'), model.select, h('span.help', {}, 'The code around each finding is sent to this service.')), guess,
    h('div.row', {}, button('Start', { look: 'main' }, async () => {
      if (!model.read().connection) throw new Error('Choose a model first.')
      const id = await start(model.read())
      box.close(); await refresh(); go('run/' + id)
    }), h('button', { type: 'button', onclick: () => box.close() }, 'Cancel'))))
  box.addEventListener('close', () => box.remove())
  document.body.append(box); box.showModal()
}

function log(id) {
  if (id) return logEntry(id)
  const count = s => state.log.filter(e => s === 'all' || e.state === s).length
  if (logFilter !== 'all' && !count(logFilter)) logFilter = 'all'
  const tabs = ['all', ...Object.keys(STATES)].filter(s => s === 'all' || count(s)).map(s =>
    h('button', { type: 'button', 'aria-pressed': String(s === logFilter), onclick: () => { logFilter = s; log() } }, `${s === 'all' ? 'All' : STATES[s][2]} ${count(s)}`))
  const row = e => h('tr', {},
    h('td.name', {}, h('a', { href: link('log/' + e.id) }, e.title), h('div.small.quiet', {}, e.repository ?? e.project)),
    h('td.mono.name.small', {}, e.file, e.line ? ':' + e.line : ''),
    h('td', {}, tag(SEVERITY[e.severity], '▲', e.severity[0].toUpperCase() + e.severity.slice(1))),
    h('td', {}, agreement(e)), h('td', {}, stateTag(e)), h('td.small.quiet', {}, date(e.foundAt)))
  const shown = state.log.filter(e => logFilter === 'all' || e.state === logFilter), canAsk = state.connections.length > 0 && shown.length > 0, open = shown.filter(e => ['open', 'real'].includes(e.state) && e.repository)
  frame('log', head('Findings log', 'What WaySafe found and you follow up. Main findings of a check with AI come here by themselves; others with “Add to the log”.', [canAsk && h('button', { type: 'button', onclick: () => askAnother(shown) }, `Ask another AI about ${shown.length === 1 ? 'this one' : `these ${shown.length}`}`),
      open.length > 0 && button('See what can be reported', { hint: 'WaySafe checks the newest version, the published flaws and the rules of each project. GitHub learns only their names.' }, async () => {
        await ask('log/prepare', { entries: open.map(e => e.id) }); await refresh(); log()
      })]),
    state.log.length ? [h('div.row', { role: 'group', 'aria-label': 'State' }, tabs), h('section.card', {}, h('div.scroll', {}, h('table', {},
      h('thead', {}, h('tr', {}, ['Finding', 'Where', 'Severity', 'Judges that agree', 'State', 'Found'].map(t => h('th', {}, t)))), h('tbody', {}, shown.map(row)))))]
      : h('div.card.empty', {}, h('h2', {}, 'Nothing here yet'), h('p.quiet', {}, 'Check a project with AI, or open a result and add a finding.'), h('a.button.main', { href: link('check') }, 'Check a project')))
}

/** What is still to do before a report may go out. The program decides, the page only shows it. AI and WaySafe do all steps but the last one; a person can stand in for each. */
function beforeReport(e, act) {
  const box = (label, facts) => h('textarea', { 'aria-label': label, placeholder: label, ...facts }), line = (label, value) => h('input', { type: 'text', 'aria-label': label, placeholder: label, value: value ?? '' })
  const say = (step, read, words = 'Save') => button(words, {}, () => act('check', { step, ...read() }))
  const web = (path, text) => h('a', { href: `https://github.com/${e.repository}/${path}`, target: '_blank', rel: 'noreferrer noopener' }, text)
  const saved = { confirmed: c => `${c.who}, ${date(c.at)}: ${c.text}`, current: c => `${date(c.at)}: ${c.commit ? 'commit ' + c.commit.slice(0, 10) : c.text}`, unknown: c => `${date(c.at)}: ${c.text}`, rules: c => `${date(c.at)}: ${c.text}`, approved: c => date(c.at) }
  const who = line('Name of the person', e.checks.confirmed?.who), what = box('What did this person check, and how? This text goes into the report.'), version = line('Version, and how you know that it is the newest'), where = box('Where did you look, and why is this another flaw?'), place = line('Where the report goes, for example the address of the private form')
  const forms = {
    confirmed: () => [h('p.quiet', {}, 'Three different AI models have to agree, and none may disagree. In a test with 20 known flaws, three models agreed on 14 of them, but also on 2 of the 20 versions in which the flaw was fixed.'), h('div', {}, button('Ask another AI', {}, async () => askAnother([e]))),
      h('details', {}, h('summary', {}, 'Or a person confirms it'), h('div.stack', {}, who, what, say('confirmed', () => ({ who: who.value, text: what.value }))))],
    current: () => e.repository ? [h('p.quiet', {}, 'WaySafe gets the newest version from GitHub and looks for the quoted code in it. Your files stay as they are.')]
      : [h('p.quiet', {}, 'WaySafe does not know this project on GitHub. If it is there, enter it below under “Is it public already?”. If not, say which version you have: WaySafe looks for the quoted code in the folder.'), version, button('Check now', {}, () => act('current', { version: version.value }))],
    unknown: () => e.repository && !e.known ? [h('p.quiet', {}, 'WaySafe asks GitHub for the published flaws of the project.')]
      : e.known && !e.known.similar.length ? [h('p.quiet', {}, `None of the ${many(e.known.all, 'published flaw')} looks similar. That is a good sign, not a proof.`)]
      : [h('p.quiet', {}, e.known?.similar.length ? 'WaySafe goes on by itself only if nothing looks similar. The similar ones are listed below.' : 'Look at the published flaws, the open reports and the change log of the project.'), where, say('unknown', () => ({ text: where.value }))],
    rules: () => [e.checks.limits.length > 0 && h('ul', {}, e.checks.limits.map(line => h('li.name', {}, line))), h('p.quiet', {}, 'WaySafe reads the rules of the project and looks for a private place. It stops if they say anything about AI or scanners: some projects do not want such reports. ', e.repository && web('security/policy', 'All rules')), place, say('rules', () => ({ text: place.value }))],
    approved: () => [h('p.quiet', {}, 'The report goes out under your name, so the last word is yours. It says openly who has checked it. If anything changes after that, you have to approve it again.'), say('approved', () => ({}), 'I have read it and approve it')],
  }
  // Once it is reported, only what was done counts, however long ago that was.
  if (!['open', 'real'].includes(e.state)) return h('section.card.stack', {}, h('h2', {}, 'What was checked before the report'), h('ul', {}, e.steps.filter(s => e.checks[s.name]).map(s => h('li.name', {}, h('strong', {}, s.title), h('div', {}, saved[s.name](e.checks[s.name]))))))
  const next = e.steps.find(s => s.lacks)?.name, open = e.steps.filter(s => s.lacks).length
  return h('section.card.stack', {}, h('h2', {}, 'Before you report it'),
    h('p' + (open ? '.note.warn' : '.note.good'), {}, open ? `Not ready: ${open} of ${e.steps.length} steps are still to do.` : 'Ready. You have approved the report. Now you can send it yourself: WaySafe never sends anything.'),
    e.repository && open > 0 && h('div', {}, button('Let WaySafe check', { look: next === 'approved' ? null : 'main', hint: 'The newest version, the published flaws and the rules of the project. GitHub learns only its name.' }, () => act('prepare', { entries: [e.id] }))),
    e.steps.map(s => h('details.step', { open: s.name === next || null }, h('summary', {}, tag(s.lacks ? 'warn' : 'good', s.lacks ? '?' : '✓', s.lacks ? 'To do' : 'Done'), ' ', s.title),
      h('div.stack', {}, s.name === 'confirmed' && !e.checks.confirmed && !s.lacks && h('p.name', {}, `${[e.judgedBy, ...e.opinions.map(o => o.model)].filter(Boolean).join(', ')} agree.`), e.checks[s.name] && h('p.name', {}, saved[s.name](e.checks[s.name])), s.lacks && h('p', {}, s.lacks), forms[s.name]()))))
}

function logEntry(id) {
  const show = e => {
    const facts = finding({ ...e.finding, main: false }, false)
    facts.querySelector('details').open = true
    facts.querySelector('h3').remove()
    const again = () => ask('log/' + id).then(show)
    const note = h('textarea', { placeholder: 'What did you see, and where? This stays in the log.', 'aria-label': 'Note' }), project = h('input', { type: 'text', value: e.repository ?? '', placeholder: 'owner/name', 'aria-label': 'Project on GitHub' })
    const move = (state_, text, look) => button(text, { look }, async () => { await ask(`log/${id}/update`, { state: state_, note: note.value }); await refresh(); await again() })
    const next = { open: [['real', 'It is real', 'main'], ['dismissed', 'Not a flaw'], ['known', 'Known already']], real: [['known', 'Known already'], ['dismissed', 'Not a flaw']],
      reported: [['fixed', 'It is fixed', 'main'], ['dismissed', 'Not a flaw']] }[e.state] ?? [['open', 'Check it again']]
    if (e.ready) next.unshift(['reported', 'I have reported it', 'main'])
    const like = e.known && (e.known.similar.length
      ? h('div.stack', {}, h('p', {}, `The project has published ${many(e.known.all, 'flaw')}. These look similar. Read them before you decide:`), h('ul', {}, e.known.similar.map(k => h('li.name', {}, h('a', { href: /^https:\/\//.test(k.url) ? k.url : null, target: '_blank', rel: 'noreferrer noopener' }, k.id), ` ${k.title} `, h('span.small.quiet', {}, k.published.slice(0, 10))))))
      : h('p', {}, e.known.all ? `None of the ${many(e.known.all, 'published flaw')} of this project looks similar. That is a good sign, not a proof.` : 'This project has published no flaws on GitHub. That says little about whether this one is known.'))
    frame('log', h('header.head', {}, h('div', {}, h('a.small', { href: link('log') }, '← Findings log'), h('div.row', {}, h('h1', {}, e.finding.title), stateTag(e)), h('p.quiet', {}, e.repository ?? e.project, `, found ${date(e.foundAt)}`, e.commit && `, version ${e.commit.slice(0, 10)}`)),
      h('div.row.no-print', {}, h('a.button', { href: `/api/log/${id}/report`, download: '' }, e.ready || ['reported', 'fixed'].includes(e.state) ? 'Draft of a report' : 'Draft, not ready to send'), h('a.button', { href: link('run/' + e.run) }, 'Where it was found'))),
      facts,
      h('section.card.stack', {}, h('h2', {}, 'Second opinion'), e.opinions.length ? e.opinions.map(o => h('div.stack', {}, h('div.row', {}, h('strong', {}, o.model), tag(...(OPINION[o.verdict] ?? OPINION.inconclusive)), h('a.small', { href: link('run/' + o.run) }, date(o.at))), h('p.name', {}, o.why)))
        : h('p.quiet', {}, 'Another AI can judge this finding without knowing what the first judge said. If it disagrees, look twice. If it agrees, that is still no proof: some models agree with almost everything.'), h('div', {}, button('Ask another AI', {}, async () => askAnother([e])))),
      h('section.card.stack', {}, h('h2', {}, 'What do you think?'), e.state === 'open' && h('p.quiet', {}, 'Read the code at this place first. WaySafe can be wrong.'), note, h('div.row', {}, next.map(([s, text, look]) => move(s, text, look)), move(null, 'Only save the note'))),
      (['open', 'real'].includes(e.state) || ['reported', 'fixed'].includes(e.state) && e.checks.approved) && beforeReport(e, async (what, body) => { await ask(what === 'prepare' ? 'log/prepare' : `log/${id}/${what}`, body); await refresh(); await again() }),
      h('section.card.stack', {}, h('h2', {}, 'Is it public already?'), h('p.quiet', {}, 'Asks GitHub for the published flaws of the project. Only its name is sent, not the finding. Needed before a report if the project is there.'), like, h('div.row', {}, project, button('Ask GitHub', {}, async () => { await ask(`log/${id}/compare`, { repository: project.value }); await again() }))),
      h('section.card.stack', {}, h('h2', {}, 'History'), h('ul', {}, h('li', {}, date(e.foundAt), ': found'), e.notes.map(n => h('li.name', {}, date(n.at), ': ', n.text)), e.seenAt !== e.foundAt && h('li', {}, date(e.seenAt), ': found again'))),
      h('p.note.warn', {}, 'A real flaw that is not public can harm people. Tell the makers of the project in private, for example with “Report a vulnerability” on its GitHub page, and publish nothing before it is fixed. WaySafe never sends anything by itself.'))
  }
  frame('log', h('p.quiet', {}, 'Loading…'))
  ask('log/' + id).then(show, e => frame('log', h('p.note.bad', {}, e.message)))
}

// --- side by side ----------------------------------------------------------------------------

function compare(ids) {
  const runs = ids.map(id => state.runs.find(r => r.id === id)).filter(Boolean)
  frame('results', head('Compare'), h('p.quiet', {}, 'Loading…'))
  ask('compare?runs=' + ids.join(',')).then(c => {
    const isOwasp = runs[0].numbers.kind === 'owasp'
    const names = { found: isOwasp ? 'Flaws found' : 'Right file named', quiet: isOwasp ? 'Quiet on safe code' : 'Quiet after the fix' }
    const keys = ['found', 'quiet'].filter(k => c.runs[0][k])
    const plot = key => h('section.card.stack', {}, h('h2', {}, names[key]), h('div.plot', {}, c.runs.map((r, i) => {
      const m = r[key], fill = h('i'), range = h('b')
      fill.style.width = percent(m.good / m.total); range.style.left = 100 * m.low + '%'; range.style.width = 100 * (m.high - m.low) + '%'
      return [h('div.who', {}, runs[i].title), h('div.lane', { hint: `${m.good} of ${m.total}. With other projects like these: ${percent(m.low)} to ${percent(m.high)}` }, fill, range), h('div.value', {}, percent(m.good / m.total))]
    }), h('div.scale', { 'aria-hidden': 'true' }, ['0%', '50%', '100%'].map(t => h('span', {}, t)))), h('p.small.quiet', {}, 'The thin line shows where the result could lie with other projects like these.'))
    const verdict = (i, key) => {
      const m = c.runs[i][key], sure = m.won + m.lost === 0 ? 'No difference.' : m.chance < .05 ? 'That is a clear difference.' : m.chance < .2 ? 'That is probably a real difference, but it could be chance.' : 'That could be chance.'
      return h('li', {}, h('strong', {}, `${names[key]}: `), `“${runs[i].title}” was right in ${m.won} where “${runs[0].title}” was wrong, and wrong in ${m.lost} where it was right. ${sure}`)
    }
    const differs = r => r.right.some(ok => ok !== r.right[0]), mixed = c.rows.some(r => r.fixed)
    const same = new Set(runs.map(r => r.numbers.rulesVersion)).size === 1
    const mark = ok => ok ? tag('good', '✓', 'Right') : tag('bad', '✕', 'Wrong')
    frame('results', head('Compare', `${many(c.common, 'result')} that all of them have${c.leftOut ? `. ${c.leftOut} others are left out` : ''}.`),
      !same && h('p.note.warn', {}, 'These tests were counted by different rules, so small differences mean nothing.'),
      keys.map(plot), h('section.card.stack', {}, h('h2', {}, 'What the difference means'), h('ul', {}, runs.slice(1).flatMap((_, i) => keys.map(k => verdict(i + 1, k))))),
      h('section.card.stack', {}, h('h2', {}, 'One by one'), h('p.small.quiet', {}, `Differences come first: ${c.rows.filter(differs).length} of ${c.rows.length}.`), h('div.scroll', {}, h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, isOwasp ? 'Program' : 'Project'), runs.map(r => h('th', {}, r.title)))),
        h('tbody', {}, c.rows.sort((a, b) => differs(b) - differs(a) || a.project.localeCompare(b.project)).map(r => h('tr', {}, h('td.name', {}, r.project, (mixed || isOwasp) && h('div.small.quiet', {}, isOwasp ? r.fixed ? 'safe' : 'has a flaw' : r.fixed ? 'after the fix' : 'with the flaw')), r.right.map(ok => h('td', {}, mark(ok))))))))))
  }, e => frame('results', head('Compare'), h('p.note.bad', {}, e.message)))
}

// --- models and tests ------------------------------------------------------------------------

const KINDS = [['openai-compatible', 'Like OpenAI (Qwen, DeepSeek, OpenRouter, a local model …)'], ['openai', 'OpenAI'], ['anthropic', 'Anthropic'], ['gemini', 'Google Gemini'], ['anthropic-compatible', 'Like Anthropic']]
const LEVELS = [['', 'As the service does it'], ['low', 'Low: cheapest and fastest'], ['medium', 'Medium'], ['high', 'High: slowest, often several times the cost']]

function editor(c) {
  const field = (label, value, facts, help) => { const input = h('input', { type: 'text', ...facts }); input.value = value ?? ''; return { input, el: h('label', {}, h('span', {}, label), input, help && h('span.help', {}, help)) } }
  const name = field('Name', c.name, { placeholder: 'Qwen, pay as you go' }), url = field('Address', c.baseUrl, { placeholder: 'https://…/v1', spellcheck: 'false' }, 'Not needed for OpenAI, Anthropic and Google.')
  const kind = h('select', {}, KINDS.map(([v, t]) => h('option', { value: v }, t))); kind.value = c.provider || 'openai-compatible'
  const keyName = field('Name of the key', c.keyName, { placeholder: 'QWEN_PAYG_API', spellcheck: 'false' }, 'Capital letters and _. Empty for a model on this computer.')
  const key = field('Key', '', { type: 'password', autocomplete: 'off', placeholder: c.id && c.hasKey ? 'Saved. Enter a new one to replace it' : '' }, 'Stays on this computer, in a file that only you can read.')
  const workspace = field('Workspace', c.workspace, { placeholder: 'wrkspc_…', spellcheck: 'false' }, 'Only if the key is for your whole organization. The ID is at platform.claude.com/settings/workspaces.')
  const fit = () => { workspace.el.hidden = kind.value !== 'anthropic' }
  kind.addEventListener('change', fit); fit()
  const reasoning = h('select', {}, LEVELS.map(([v, t]) => h('option', { value: v }, t))); reasoning.value = c.reasoning ?? ''
  const hand = h('input', { type: 'checkbox', checked: !!c.byHandOnly }), note = field('Note', c.note)
  const rows = h('tbody'), add = (m = {}) => {
    const cell = (value, type, placeholder) => { const i = h('input', { type, placeholder, 'aria-label': placeholder, step: 'any' }); i.value = value ?? ''; return i }
    const parts = [cell(m.name, 'text', 'qwen3.8-flash'), cell(m.label, 'text', 'Name to show'), cell(m.input, 'number', '$ in'), cell(m.output, 'number', '$ out')]
    const row = h('tr', {}, parts.map(p => h('td', {}, p)), h('td', {}, h('button.link', { type: 'button', onclick: () => row.remove() }, 'Remove'))); row.read = () => ({ name: parts[0].value.trim(), label: parts[1].value.trim(), input: parts[2].value ? Number(parts[2].value) : null, output: parts[3].value ? Number(parts[3].value) : null }); rows.append(row)
  }
  c.models?.length ? c.models.forEach(add) : add()
  url.input.addEventListener('change', () => { if (/\b(token|coding)-plan\b/.test(url.input.value) && !hand.checked) { hand.checked = true; note.input.value ||= 'The terms of this plan forbid scripts and batch runs.' } })
  const box = h('dialog', {}, h('div.stack', {}, h('h2', {}, c.id ? 'Change ' + c.name : 'Add a model service'), h('div.fields', {}, name.el, h('label', {}, h('span', {}, 'Kind'), kind)), url.el, h('div.fields', {}, keyName.el, key.el), workspace.el,
    h('label', {}, h('span', {}, 'Reasoning'), reasoning, h('span.help', {}, 'How much the models think before they answer. It is paid for like the answer.')),
    h('div', {}, h('h3', {}, 'Models'), h('p.help', {}, 'Prices are in dollars for a million tokens, only for the estimate.'), h('div.scroll', {}, h('table', {}, h('thead', {}, h('tr', {}, ['Model', 'Shown as', '$ in', '$ out', ''].map(t => h('th', {}, t)))), rows)), h('button.link', { type: 'button', onclick: () => add() }, 'Add another model')),
    h('label.check', {}, hand, h('span', {}, 'Only for work by hand', h('br'), h('span.help', {}, 'For plans whose terms forbid scripts. It cannot be used for tests then.'))), note.el,
    h('div.row', {}, button('Save', { look: 'main' }, async () => {
      const saved = { ...c, helper: undefined, name: name.input.value, provider: kind.value, baseUrl: url.input.value || null, keyName: keyName.input.value.trim() || null, workspace: workspace.input.value.trim() || null, reasoning: reasoning.value || null, byHandOnly: hand.checked, note: note.input.value, models: [...rows.children].map(r => r.read()).filter(m => m.name) }
      if (key.input.value) await ask('models/key', { name: saved.keyName ?? '', key: key.input.value })
      await ask('models/save', saved)
      box.close(); await refresh(true)
    }), h('button', { type: 'button', onclick: () => box.close() }, 'Cancel'))))
  box.addEventListener('close', () => box.remove())
  document.body.append(box); box.showModal()
}

function models() {
  const service = c => {
    const out = h('div', { hidden: true })
    return h('section.card.stack', {}, h('div.head', {}, h('div', {}, h('h2', {}, c.name), h('p.small.quiet.name', {}, c.baseUrl ?? KINDS.find(k => k[0] === c.provider)?.[1])),
      h('div.row', {}, button('Check', {}, async () => {
        out.hidden = false; out.replaceChildren(h('p.quiet', {}, 'Asking…'))
        try {
          const { models } = await ask(`models/${c.id}/check`, {}), known = c.models.map(m => m.name), missing = models.length ? known.filter(m => !models.includes(m)) : []
          out.replaceChildren(...[h('p.note', {}, models.length ? `It answers and offers ${many(models.length, 'model')}. ` : 'It answers, but does not say which models it has.', missing.length ? `Not among them: ${missing.join(', ')}.` : ''), models.length > 0 && h('details', {}, h('summary', {}, 'Show them'), h('p.mono.name', {}, models.join(', ')))].filter(Boolean))
        } catch (e) { out.replaceChildren(h('p.note.bad', {}, e.message)) }
      }), button('Change', {}, async () => editor(c)), button('Remove', {}, async () => { if (confirm(`Remove "${c.name}"?`)) { await ask(`models/${c.id}/remove`, {}); await refresh(true) } }))),
    h('div.row', {}, c.hasKey ? tag('good', '✓', c.keyName ? 'Key is there' : 'No key needed') : tag('bad', '✕', `Key ${c.keyName} is missing`), c.byHandOnly && tag('warn', '!', 'Only by hand, not for tests'), c.reasoning && h('span.tag', {}, `Reasoning: ${c.reasoning}`), c.models.map(m => h('span.tag', {}, m.label || m.name))),
    c.note && h('p.small.quiet', {}, c.note), out)
  }
  const folder = folderField('Folder of the test', 'VLoc Bench, OWASP BenchmarkPython, RealVuln, or your own in the form of VLoc Bench.'), name = h('input', { type: 'text', placeholder: 'My test' })
  const old = folderField('Folder with results of earlier tests', 'They then appear under Results. Nothing in the folder is changed.')
  frame('models', head('Models and tests', 'Which AI services WaySafe can use, and what it is measured with.', h('button.main', { type: 'button', onclick: () => editor({}) }, 'Add a model service')),
    state.connections.length ? state.connections.map(service) : h('div.card.empty', {}, h('h2', {}, 'No model service yet'), h('p.quiet', {}, 'Add one with its address and key.')),
    h('section.card.stack', {}, h('h2', {}, 'Tests'), state.tests.map(t => h('div.head', {}, h('div', {}, h('strong', {}, t.name), h('span.small.quiet.name', {}, t.about), h('span.mono.name.quiet', {}, t.folder)), h('div.row', {}, !t.isThere && tag('bad', '✕', 'Folder missing'), button('Remove', {}, async () => { if (confirm(`Remove "${t.name}" from the list? Its files stay.`)) { await ask(`tests/${t.id}/remove`, {}); await refresh(true) } })))),
      h('details', {}, h('summary', {}, 'Add a test'), h('div.stack', {}, folder.el, h('label', {}, h('span', {}, 'Name'), name), h('div', {}, button('Add', { look: 'main' }, async () => { await ask('tests/save', { folder: folder.input.value, name: name.value }); await refresh(true) }))))),
    h('section.card.stack', {}, h('h2', {}, 'Earlier results'), old.el, h('div', {}, button('Add', {}, async () => { await ask('results/add', { folder: old.input.value }); await refresh(true); go('results') }))))
}

// --- running ---------------------------------------------------------------------------------

function draw() {
  const [page, id] = location.hash.replace(/^#\//, '').split('/')
  document.getElementById('hint').hidden = true
  if (page !== 'run') sheet = null
  const show = { '': overview, check, test, results, models, log: () => log(id), run: () => onlyRun(id), compare: () => compare((id ?? '').split(',')) }[page] ?? overview
  show()
}

async function refresh(always) {
  const now = await ask('state'), changed = JSON.stringify(now) !== JSON.stringify(state)
  state = now
  // A form that somebody is filling in stays as it is.
  const isForm = /^#\/(check|test|models|results|compare|log\/)/.test(location.hash)
  const isLive = state.runs.some(r => r.status === 'running')
  if (always || ((changed || isLive) && !isForm && !document.querySelector('dialog[open]'))) draw()
}

try { if (localStorage.theme) document.documentElement.dataset.theme = localStorage.theme } catch { /* private window */ }
if (data) {
  document.body.classList.add('shared')
  app.append(h('main', {}, runPage(data.run), data.run.kind === 'test' && !isReal(data.run) && h('p.note.warn', {}, 'Some of these findings may be real flaws that nobody has published yet. Tell the makers of a project first, and share this file with care.'), h('p.small.quiet', {}, `Made with WaySafe ${data.version}.`)))
} else {
  addEventListener('hashchange', () => { scrollTo(0, 0); draw() })
  refresh(true).catch(e => app.replaceChildren(h('main', {}, h('p.note.bad', {}, e.message))))
  setInterval(() => { if (!document.hidden) refresh().catch(() => {
    if (!document.getElementById('gone')) app.prepend(h('p.note.bad', { id: 'gone', role: 'alert' }, 'WaySafe does not answer. Start it again with waysafe ui and reload this page.'))
  }) }, 2500)
}
