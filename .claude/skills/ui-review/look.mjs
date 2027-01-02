// What to look at, and pictures of it. Reads surfaces.md beside this file.
//
//   node look.mjs list [BASE | --all]           the surfaces a change touches (BASE: origin/main)
//   node look.mjs draw <folder | URL> OUT [NAME…] [--sizes normal,dark]
//   node look.mjs draw <folder | URL> OUT --steps "Home > Export"     one state that is not in the list
//   node look.mjs serve <folder>                the build at an address, to use it in a browser
//
// `list` exits 1 when a file that draws is in no section of surfaces.md, or a section names a file
// that is gone. `draw` opens a browser build of the app in a Chromium already on the machine (or
// CHROMIUM=/path), walks each `open` line, and writes the grids of each surface, every picture at full
// size in OUT/shots/, and the texts that are cut off in OUT/cut.txt. It exits 1 when a state was not
// taken: nothing to press, or a changed answer the app never asked for. NO CHANGE names a press the
// page did not react to, SAME PICTURE two states that came out alike. A picture ends where the
// window does: the "tall" size is the one that shows what is further down. It needs Node 22 and
// installs nothing.
import { execFileSync, spawn } from 'node:child_process'
import fs from 'node:fs'
import http from 'node:http'
import os from 'node:os'
import path from 'node:path'

const HERE = import.meta.dirname, START = process.cwd()
const git = (...a) => execFileSync('git', a, { encoding: 'utf8', maxBuffer: 1 << 28 })
const ROOT = execFileSync('git', ['-C', HERE, 'rev-parse', '--show-toplevel'], { encoding: 'utf8' }).trim()
process.chdir(ROOT)
const sleep = ms => new Promise(r => setTimeout(r, ms))
const stop = why => { console.error(`look: ${why}`); process.exit(2) }

/** {head: {source, styles, sizes, …}, sections: [{name, opens: [[state, steps]], hand, files}]} */
function surfaces() {
  const head = {}, sections = []
  for (const line of fs.readFileSync(path.join(HERE, 'surfaces.md'), 'utf8').split('\n')) {
    const title = line.match(/^## (.+)/), item = line.match(/^- ([a-z ]+?)(?: \((.+?)\))?: (.+)/)
    if (title) sections.push({ name: title[1].trim(), opens: [], hand: '', files: [] })
    else if (item) {
      const [, key, state, value] = item, s = sections.at(-1)
      if (!s) head[key] = value.trim()
      else if (key === 'open') s.opens.push([state || 'as opened', value.trim()])
      else if (key === 'by hand') s.hand = value.trim()
      else if (key === 'files') s.files.push(...value.trim().split(/\s+/))
      else stop(`surfaces.md, ${s.name}: no such line as "${key}:"`)
    }
  }
  return { head, sections }
}

// ---------------------------------------------------------------- list

function list(base) {
  const { head, sections } = surfaces(), src = head.source.replace(/\/?$/, '/')
  const text = {}
  for (const f of git('ls-files', '-co', '--exclude-standard', '--', src).split('\n'))
    if (f.endsWith('.rs') && !/(^|\/)(tests?|demo|ipc_mock|test_support)(\/|\.rs$)/.test(f.slice(src.length)) && fs.existsSync(f))
      text[f.slice(src.length, -3)] = fs.readFileSync(f, 'utf8')
  const inside = (f, name) => name.endsWith('/') ? f.startsWith(name) : f === name
  const home = f => sections.filter(s => s.files.some(n => inside(f, n)))
  const draws = Object.keys(text).filter(f => /\bview!\s*[{([]/.test(text[f]))
  const faults = [
    ...draws.filter(f => !home(f).length).map(f => `NOT PLACED: ${f} draws and is in no section of surfaces.md`),
    ...sections.flatMap(s => s.files.filter(n => !Object.keys(text).some(f => inside(f, n))).map(n => `GONE: ${s.name} names ${n}`))]

  // Up from a file to the surfaces that show it: by its own section when that can be opened, else
  // by whoever uses its components and view helpers.
  const made = f => [...text[f].matchAll(/#\[component[^\]]*\]\s*(?:#\[[^\]]*\]\s*)*(?:pub(?:\([^)]*\))?\s+)?fn\s+(\w+)/g)].map(m => `<${m[1]}\\b`)
    .concat([...text[f].matchAll(/fn\s+(\w+)[^{;]*->\s*(?:impl IntoView|AnyView)/g)].map(m => `\\b${m[1]}\\(`))
  const hits = new Map()
  const add = (s, why) => hits.set(s, new Set([...(hits.get(s) || []), why]))
  const climb = (f, why, seen = new Set()) => {
    if (seen.has(f)) return
    seen.add(f)
    const shown = home(f).filter(s => s.opens.length || s.hand)
    shown.forEach(s => add(s, why))
    const names = shown.length ? [] : made(f)
    if (names.length) {
      const used = new RegExp(names.join('|'))
      draws.filter(g => g !== f && used.test(text[g])).forEach(g => climb(g, why, seen))
    }
  }

  const untraced = []
  if (base === '--all') sections.filter(s => s.opens.length || s.hand).forEach(s => add(s, 'all'))
  else {
    const from = git('merge-base', base, 'HEAD').trim()
    const changed = (git('diff', '--name-only', from) + git('ls-files', '-o', '--exclude-standard')).split('\n')
    for (const f of changed.filter(f => f.startsWith(src) && f.endsWith('.rs'))) {
      const name = f.slice(src.length, -3)
      if (draws.includes(name)) climb(name, name)
      else if (text[name]) untraced.push(name)
    }
    if (changed.includes(head.styles)) {
      const css = fs.readFileSync(head.styles, 'utf8').split('\n'), classes = new Set()
      for (const [, at, n] of git('diff', '-U0', from, '--', head.styles).matchAll(/^@@ .*?\+(\d+)(?:,(\d+))? @@/gm)) {
        let top = Math.max(0, at - 1)
        while (top > 0 && !/^\}/.test(css[top - 1])) top--   // back to the start of this rule
        const rule = css.slice(top, Number(at) + Number(n ?? 1)).join('\n')
        if (/^\s*(:root|html|body|\*)/m.test(rule)) untraced.push(`${head.styles}:${at} (a token or a page-wide rule: every surface)`)
        for (const [, c] of rule.matchAll(/\.([a-zA-Z][\w-]+)/g)) classes.add(c)
      }
      for (const c of classes) {
        const word = new RegExp(`(?<![\\w-])${c}(?![\\w-])`)
        draws.filter(f => word.test(text[f])).forEach(f => climb(f, `.${c}`))
      }
    }
  }
  for (const [s, why] of hits) {
    console.log(`\n${s.name}${why.has('all') ? '' : `   (by ${[...why].slice(0, 4).join(', ')}${why.size > 4 ? ` +${why.size - 4}` : ''})`}`)
    s.opens.forEach(([state, steps]) => console.log(`  ${state}: ${steps}`))
    if (s.hand) console.log(`  BY HAND: ${s.hand}`)
  }
  console.log(`\n${hits.size} of ${sections.filter(s => s.opens.length || s.hand).length} surfaces`)
  if (untraced.length) console.log(`NOT TRACED, find what shows them: ${untraced.join(', ')}`)
  faults.forEach(f => console.log(f))
  process.exitCode = faults.length ? 1 : 0
}

// ---------------------------------------------------------------- draw

function browser() {
  const dirs = (d, inner) => { try { return fs.readdirSync(d).sort().reverse().map(x => path.join(d, x, ...inner)) } catch { return [] } }
  const app = n => `/Applications/${n}.app/Contents/MacOS/${n}`
  const shells = [path.join(os.homedir(), 'Library/Caches/ms-playwright'), path.join(os.homedir(), '.cache/ms-playwright')]
    .flatMap(d => ['mac-arm64', 'mac-x64', 'linux64'].flatMap(p => dirs(d, [`chrome-headless-shell-${p}`, 'chrome-headless-shell'])))
  return [process.env.CHROMIUM, ...shells, ...['Google Chrome', 'Chromium', 'Microsoft Edge'].map(app),
    '/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser'].find(p => p && fs.existsSync(p))
}

const TYPES = { html: 'text/html', js: 'text/javascript', css: 'text/css', wasm: 'application/wasm', json: 'application/json',
  svg: 'image/svg+xml', png: 'image/png', ico: 'image/x-icon', woff2: 'font/woff2' }
async function serve(folder) {
  const files = new Map()   // a request only ever picks from this list, so it cannot leave the folder
  const walk = (d, at) => { for (const e of fs.readdirSync(d, { withFileTypes: true }))
    e.isDirectory() ? walk(path.join(d, e.name), `${at}${e.name}/`) : files.set(at + e.name, path.join(d, e.name)) }
  if (fs.existsSync(folder)) walk(folder, '/')
  if (!files.has('/index.html')) stop(`no index.html in ${folder}; build the demo first (SKILL.md, section 2)`)
  const server = http.createServer((req, res) => {
    const file = files.get(new URL(req.url, 'http://x').pathname) || files.get('/index.html')
    res.writeHead(200, { 'Content-Type': TYPES[path.extname(file).slice(1)] || 'application/octet-stream' })
    fs.createReadStream(file).pipe(res)
  })
  await new Promise(r => server.listen(0, '127.0.0.1', r))
  return { server, url: `http://127.0.0.1:${server.address().port}/` }
}

// Runs in the page before the app does. Answers the app's backend calls: `app` from the recorded
// answers, `fail`, `hang` and `set` on top of whatever answers them.
function bridge(answers, edits) {
  const asked = window.__asked = new Set()
  const wrap = inner => async (cmd, args) => {
    asked.add(cmd)
    const mine = edits.filter(e => e.cmd === cmd)
    if (mine.some(e => e.verb === 'hang')) return new Promise(() => {})
    const bad = mine.find(e => e.verb === 'fail')
    if (bad) throw { code: 'network', message: bad.value || 'The service did not answer. Try again in a minute.', retryable: true }
    const whole = mine.findLast(e => e.verb === 'set' && !e.at.length)   // a command the demo refuses can be answered too
    let out = whole ? structuredClone(whole.value) : await inner(cmd, args)
    for (const { at, value } of mine.filter(e => e.verb === 'set')) {
      out = structuredClone(out)
      if (!at.length) continue
      let to = out
      for (const k of at.slice(0, -1)) to = to[k]
      to[at.at(-1)] = value
    }
    return out
  }
  if (answers) {
    const invoke = wrap(async cmd => { if (cmd in answers) return structuredClone(answers[cmd]); return null })
    window.__TAURI__ = { core: { invoke }, event: { listen: async () => () => {} } }
  } else if (edits.length) {
    let held
    Object.defineProperty(window, '__TAURI_INTERNALS__', { configurable: true, get: () => held,
      set: v => { const inner = v.invoke; held = v; v.invoke = wrap((c, a) => inner.call(v, c, a)) } })
  }
}

// Runs in the page: where to press for a label, inside the top dialog when one is open.
function find(want, field) {
  const flat = s => (s || '').replace(/\s+/g, ' ').replace(/^[^\p{L}\p{N}]+/u, '').trim()   // without a leading + or ▸
  const seen = e => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0 && getComputedStyle(e).visibility !== 'hidden' }
  const said = e => [e.getAttribute('aria-label'), e.innerText, e.title, e.placeholder, e.labels?.[0]?.innerText].map(flat).filter(Boolean)
  const what = field ? 'input,textarea,select' : 'button,a,summary,label,select,input,[role],tr,li,[tabindex]'
  const [, label, nth] = want.match(/^(.*?)(?:#(\d+))?$/), name = flat(label)
  for (const root of [...[...document.querySelectorAll('[aria-modal="true"]')].filter(seen).reverse(), document]) {
    const all = [...root.querySelectorAll(what)].filter(seen)
    const low = name.toLowerCase()   // a style sheet may print a label in capitals
    const hits = [s => s === name, s => s.toLowerCase() === low, s => s.startsWith(name), s => s.toLowerCase().startsWith(low)]
      .map(same => all.filter(e => said(e).some(same))).find(f => f.length) || []
    if (!hits.some(e => said(e).some(s => s.toLowerCase() === low))) hits.sort((a, b) => flat(a.innerText).length - flat(b.innerText).length)
    const hit = hits[(nth || 1) - 1]
    if (!hit) continue
    hit.scrollIntoView({ block: 'nearest' })
    if (field) { hit.focus(); hit.select?.() }
    const r = hit.getBoundingClientRect()
    return [r.x + r.width / 2, r.y + r.height / 2]
  }
  return null
}

// Runs in the page: all that a press could have changed.
const look = `document.body.innerHTML + [...document.querySelectorAll('*')].map(e => e.scrollTop || '').join('')`

// Runs in the page: texts a person cannot read whole, in the top dialog when one is open.
function cut() {
  const out = new Set(), flat = s => s.replace(/\s+/g, ' ').trim()
  const top = [...document.querySelectorAll('[aria-modal="true"]')].filter(e => e.getBoundingClientRect().height > 0).at(-1)
  const scrolls = e => { for (; e; e = e.parentElement) if (/auto|scroll/.test(getComputedStyle(e).overflowX)) return true; return false }
  const walker = document.createTreeWalker(top || document.body, NodeFilter.SHOW_TEXT)
  for (let n; (n = walker.nextNode());) {
    const e = n.parentElement, words = flat(n.data)
    if (!words || e.closest('.visually-hidden,[aria-hidden="true"],script,style,option')) continue
    const r = e.getBoundingClientRect(), css = getComputedStyle(e)
    if (r.width < 2 || r.height < 2 || css.visibility === 'hidden' || r.bottom < 0 || r.top > innerHeight) continue
    const clips = o => o === 'hidden' || o === 'clip'
    if (clips(css.overflowX) && e.scrollWidth > e.clientWidth + 1 || clips(css.overflowY) && e.scrollHeight > e.clientHeight + 2)
      out.add(`${e.closest('[title]') ? 'shortened, whole on hover' : 'cut off'}: ${words}`)
    else if (r.right > innerWidth + 1 && !scrolls(e)) out.add(`past the window's edge: ${words}`)
    for (const m of n.data.matchAll(/[A-Za-z]{4,}/g)) {
      const range = document.createRange()
      range.setStart(n, m.index); range.setEnd(n, m.index + m[0].length)
      const lines = new Set([...range.getClientRects()].filter(b => b.width > 0).map(b => Math.round(b.top)))
      if (lines.size > 1) out.add(`broken inside "${m[0]}": ${words}`)
    }
  }
  if (document.documentElement.scrollWidth > innerWidth + 1) out.add(`the page is wider than the window by ${document.documentElement.scrollWidth - innerWidth} px`)
  return [...out].map(s => s.slice(0, 120))
}

async function connect(url) {
  const ws = new WebSocket(url), waiting = new Map()
  await new Promise((r, x) => { ws.onopen = r; ws.onerror = x })
  let id = 0
  ws.onmessage = e => { const m = JSON.parse(e.data); waiting.get(m.id)?.(m); waiting.delete(m.id) }
  ws.onclose = () => { for (const end of waiting.values()) end({ error: { message: 'the tab is gone' } }) }
  const cdp = (method, params = {}) => new Promise((r, x) => {
    waiting.set(++id, m => m.error ? x(new Error(`${method}: ${m.error.message}`)) : r(m.result))
    ws.send(JSON.stringify({ id, method, params }))
  })
  return cdp
}

/** A tab with storage of its own, so what one state makes the app remember never reaches another. */
async function tab(port) {
  const own = (await (await fetch(`http://127.0.0.1:${port}/json/version`)).json()).webSocketDebuggerUrl
  const all = await connect(own), { browserContextId } = await all('Target.createBrowserContext', { disposeOnDetach: true })
  const { targetId } = await all('Target.createTarget', { url: 'about:blank', browserContextId })
  const cdp = await connect(`ws://127.0.0.1:${port}/devtools/page/${targetId}`)
  const js = async (f, ...args) => {
    const expression = typeof f === 'string' ? f : `(${f})(${args.map(a => JSON.stringify(a ?? null)).join(',')})`
    const { result, exceptionDetails: bad } = await cdp('Runtime.evaluate', { expression, returnByValue: true })
    if (bad) throw new Error(`in the page: ${bad.exception?.description?.split('\n')[0] || bad.text}`)
    return result.value
  }
  // Settled: something on the page and the same for half a second. A page that never rests is
  // taken as it is after `most` tries.
  const settle = async (most = 32, every = 125) => {
    for (let last = null, same = 0, i = 0; i < most && same < 4; i++) {
      await sleep(every)
      const now = await js(`document.readyState === 'complete' && document.body.innerText.trim() ? document.body.innerText + document.body.innerHTML.length : ''`)
      same = now && now === last ? same + 1 : 0
      last = now
    }
  }
  const mouse = (type, [x, y], more = {}) => cdp('Input.dispatchMouseEvent', { type, x, y, ...more })
  const press = async key => {
    const code = { Tab: 9, Enter: 13, Escape: 27, Space: 32, End: 35, Home: 36, ArrowLeft: 37, ArrowUp: 38, ArrowRight: 39, ArrowDown: 40 }[key]
    const text = key === 'Enter' ? '\r' : key === 'Space' ? ' ' : code ? undefined : key
    const k = { key: key === 'Space' ? ' ' : key, code: code ? key : undefined, windowsVirtualKeyCode: code }
    await cdp('Input.dispatchKeyEvent', { type: 'keyDown', text, ...k })
    await cdp('Input.dispatchKeyEvent', { type: 'keyUp', ...k })
  }
  return { cdp, js, settle, mouse, press, close: () => all('Target.disposeBrowserContext', { browserContextId }).catch(() => {}) }
}

async function size(t, [, w, h, zoom, dark]) {
  await t.cdp('Emulation.setDeviceMetricsOverride', { width: Math.round(w / zoom), height: Math.round(h / zoom), deviceScaleFactor: zoom, mobile: false })
  await t.cdp('Emulation.setEmulatedMedia', { features: [
    { name: 'prefers-color-scheme', value: dark ? 'dark' : 'light' }, { name: 'prefers-reduced-motion', value: 'reduce' }] })
}

/** Opens one state and takes it at every size. {shots: [[size name, file]], cuts: [...], missing} */
async function take(port, site, answers, job, sizes, out) {
  const t = await tab(port), before = [], after = []
  const late = setTimeout(t.close, 60_000)   // a tab that stops answering ends its state, not the run
  let recorded = null
  for (const step of job.steps.split(' > ').map(s => s.trim())) {
    const m = step.match(/^(fail|hang|set):([\w|:]+)((?:\.\w+)*)(?:=(.*))?$/)
    if (step === 'app') recorded = answers || stop('surfaces.md has no "answers:" for an `app` step')
    else if (!m) after.push(step)
    else before.push({ verb: m[1], cmd: m[2], at: m[3].split('.').filter(Boolean), value: m[1] === 'set' ? JSON.parse(m[4]) : m[4] })
  }
  try {
    await t.cdp('Page.enable')
    if (recorded || before.length) await t.cdp('Page.addScriptToEvaluateOnNewDocument', { source: `(${bridge})(${JSON.stringify(recorded)},${JSON.stringify(before)})` })
    await size(t, sizes[0])
    await t.cdp('Page.navigate', { url: site })
    await t.settle(160)
    for (const step of after) {
      const key = step.match(/^key:(.+)$/), typed = step.match(/^(.+?)=(.*)$/)
      if (key) await t.press(key[1])
      else {
        let at = null
        for (let i = 0; i < 20 && !(at = await t.js(find, typed ? typed[1] : step, !!typed)); i++) await sleep(250)
        if (!at) return { shots: [], cuts: [], missing: `nothing to press for "${step}"` }
        if (typed) await t.cdp('Input.insertText', { text: typed[2] })
        else {
          const was = await t.js(look)
          await t.mouse('mouseMoved', at)
          await t.mouse('mousePressed', at, { button: 'left', clickCount: 1 })
          await t.mouse('mouseReleased', at, { button: 'left', clickCount: 1 })
          await t.mouse('mouseMoved', [1, 1])
          await t.settle()
          if (was === await t.js(look)) console.log(`NO CHANGE: ${job.surface}, ${job.state}: after pressing "${step}"`)
          continue
        }
      }
      await t.settle()
    }
    // An edit to a command the app never sent leaves the ordinary screen under a label that says otherwise.
    const asked = before.length ? await t.js('[...window.__asked]') : []
    const idle = before.filter(e => !asked.includes(e.cmd)).map(e => e.cmd)
    if (idle.length) return { shots: [], cuts: [], missing: `the app never asked for ${idle.join(', ')}; it asked for ${asked.join(', ') || 'nothing'}` }
    const shots = [], cuts = []
    for (const s of sizes) {
      await size(t, s)
      await t.settle(12, 60)
      const file = path.join(out, 'shots', `${job.file} ${s[0]}.png`)
      fs.writeFileSync(file, Buffer.from((await t.cdp('Page.captureScreenshot', { format: 'png' })).data, 'base64'))
      shots.push([s[0], file])
      cuts.push(...(await t.js(cut)).map(c => [c, `${job.surface}, ${job.state}, ${s[0]}`]))
    }
    return { shots, cuts }
  } finally { clearTimeout(late); await t.close() }
}

/** The rows of a grid in pages, each short enough to read when it is shown as one picture. */
const TALLEST = 700
function pages(rows, sizes) {
  const row = 60 + Math.max(...sizes.map(([, w, h]) => Math.min(TALLEST, 520 * h / w))), most = Math.max(1, Math.floor(2600 / row))
  return Array.from({ length: Math.ceil(rows.length / most) }, (_, i) => rows.slice(i * most, (i + 1) * most))
}

/** One page of a surface: a row a state, a column a size. */
async function grid(port, file, name, rows, sizes) {
  const t = await tab(port), esc = s => s.replace(/[&<]/g, c => ({ '&': '&amp;', '<': '&lt;' })[c])
  const cell = f => `<td>${f ? `<img src="data:image/png;base64,${fs.readFileSync(f).toString('base64')}">` : 'not taken'}</td>`
  const html = `<style>body{margin:12px;background:#444;color:#fff;font:15px system-ui;width:max-content}td,th{padding:4px 6px;text-align:left;vertical-align:top}
    img{width:520px;max-height:${TALLEST}px;object-fit:cover;object-position:top;display:block}</style><table><tr><th>${esc(name)}</th></tr>${rows.map(r => `<tr><th colspan=9>${esc(r.state)}</th></tr><tr>${sizes.map(s =>
      `<th>${esc(s[0])}</th>`).join('')}</tr><tr>${sizes.map(s => cell(r.shots.find(x => x[0] === s[0])?.[1])).join('')}</tr>`).join('')}</table>`
  try {
    await t.cdp('Page.enable')
    const { frameTree } = await t.cdp('Page.getFrameTree')
    await t.cdp('Page.setDocumentContent', { frameId: frameTree.frame.id, html })
    await t.js('1')
    for (let i = 0; i < 40 && !await t.js(`[...document.images].every(i => i.complete)`); i++) await sleep(100)
    const [width, height] = await t.js(`[document.body.scrollWidth + 24, document.body.scrollHeight + 24]`)
    const { data } = await t.cdp('Page.captureScreenshot', { format: 'png', captureBeyondViewport: true, clip: { x: 0, y: 0, width, height, scale: 1 } })
    fs.writeFileSync(file, Buffer.from(data, 'base64'))
  } finally { await t.close() }
}

async function draw(target, out, args) {
  const { head, sections } = surfaces()
  const option = name => { const i = args.indexOf(name); return i < 0 ? null : args.splice(i, 2)[1] || stop(`${name} needs a value`) }
  const wanted = option('--sizes')?.split(',').map(s => s.trim()), steps = option('--steps')
  let sizes = head.sizes.split(';').map(s => {
    const [, name, w, h, zoom, dark] = s.trim().match(/^(.+?) (\d+)x(\d+)(?: x([\d.]+))?( dark)?$/) || stop(`surfaces.md: size "${s.trim()}"`)
    return [name, +w, +h, +(zoom || 1), !!dark]
  })
  if (wanted) sizes = wanted.map(n => sizes.find(s => s[0] === n) || stop(`no size "${n}"; there are ${sizes.map(s => s[0]).join(', ')}`))
  const picked = steps ? [{ name: 'Steps', opens: [[steps, steps]], hand: '' }] : args.length ? args.map(n => sections.find(s => s.name.toLowerCase() === n.toLowerCase()) || stop(`no surface "${n}"`)) : sections
  const slug = s => s.replace(/[^\w]+/g, '-').replace(/^-|-$/g, '').toLowerCase()
  const jobs = picked.flatMap(s => s.opens.map(([state, steps]) => ({ surface: s.name, state, steps, file: `${slug(s.name)} ${slug(state).slice(0, 80)}` })))
  const bin = browser() || stop('no Chromium found; set CHROMIUM=/path/to/browser')
  fs.mkdirSync(path.join(out, 'shots'), { recursive: true })
  const site = /^https?:/.test(target) ? { url: target } : await serve(target)
  const answers = head.answers ? JSON.parse(fs.readFileSync(head.answers, 'utf8')).commands : null
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'look-'))   // never the user's own
  const proc = spawn(bin, ['--headless', '--remote-debugging-port=0', `--user-data-dir=${profile}`, '--no-first-run', 'about:blank'], { stdio: 'ignore' })
  const gone = new Promise(r => proc.once('exit', r))
  for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.once(signal, () => { proc.kill(); process.exit(130) })
  let failed = 0
  try {
    let port
    for (let i = 0; i < 150 && !port; i++) {
      await sleep(200)
      try { port = fs.readFileSync(path.join(profile, 'DevToolsActivePort'), 'utf8').split('\n')[0] } catch {}
    }
    if (!port) throw new Error(`the browser did not start: ${bin}`)
    const queue = [...jobs], cuts = []
    await Promise.all(Array.from({ length: 4 }, async () => {
      for (let job; (job = queue.shift());) {
        const got = await take(port, site.url, answers, job, sizes, out).catch(e => ({ shots: [], cuts: [], missing: e.message }))
        Object.assign(job, got)
        cuts.push(...got.cuts)
        if (got.missing) { failed++; console.log(`NOT TAKEN: ${job.surface}, ${job.state}: ${got.missing}`) }
      }
    }))
    for (const s of picked.filter(s => s.opens.length)) {
      const alike = Map.groupBy(jobs.filter(j => j.surface === s.name && j.shots.length), j => fs.readFileSync(j.shots[0][1]).toString('base64'))
      for (const same of alike.values()) if (same.length > 1) console.log(`SAME PICTURE: ${s.name}: ${same.map(j => j.state).join(' and ')}`)
      const files = pages(jobs.filter(j => j.surface === s.name), sizes).map((rows, i) => [path.join(out, `${slug(s.name)}${i ? `-${i + 1}` : ''}.png`), rows])
      await Promise.all(files.map(([file, rows]) => grid(port, file, s.name, rows, sizes)))
      console.log(`${s.name}: ${files.map(f => f[0]).join(' ')}${s.hand ? `   BY HAND: ${s.hand}` : ''}`)
    }
    const where = Map.groupBy(cuts, c => c[0]), hover = c => c.startsWith('shortened')
    const texts = [...where.keys()].sort((a, b) => hover(a) - hover(b) || a.localeCompare(b))
    fs.writeFileSync(path.join(out, 'cut.txt'), texts.map(c => `${c}\n    ${where.get(c).slice(0, 3).map(w => w[1]).join('; ')}${where.get(c).length > 3 ? `; +${where.get(c).length - 3}` : ''}\n`).join(''))
    const plain = texts.filter(c => !hover(c)).length
    console.log(`${jobs.length - failed} of ${jobs.length} states at ${sizes.length} sizes; ${plain} cut texts, ${texts.length - plain} more that hover shows whole: ${path.join(out, 'cut.txt')}`)
  } catch (e) {
    failed++
    console.error(`stopped: ${e.message || e}`)
  } finally {
    proc.kill()
    await Promise.race([gone, sleep(3000)])
    fs.rmSync(profile, { recursive: true, force: true, maxRetries: 5 })
    site.server?.close()
  }
  process.exitCode = failed ? 1 : 0
}

const [verb, ...args] = process.argv.slice(2)
const from = p => /^https?:/.test(p) ? p : path.resolve(START, p)
if (verb === 'list' && args.length < 2) list(args[0] || 'origin/main')
else if (verb === 'draw' && args.length > 1) await draw(from(args[0]), from(args[1]), args.slice(2))
else if (verb === 'serve' && args.length === 1) console.log(`${(await serve(from(args[0]))).url}   until this is stopped`)
else stop('usage: node look.mjs list [BASE | --all]  |  draw <folder | URL> OUT [NAME…] [--sizes a,b] [--steps "A > B"]  |  serve <folder>')
