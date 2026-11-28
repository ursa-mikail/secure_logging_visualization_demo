import React, { useCallback, useEffect, useRef, useState } from 'react'

const GLYPHS = 'ΞΨΩ░▒▓#@$%&*+=<>/|~0123456789ABCDEF'
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))
const short = (h, n = 8) => (h ? h.slice(0, n) + '…' + h.slice(-4) : '')
const BIST_NAMES = [
  'SHA-256 known-answer test',
  'Ed25519 known-answer test',
  'AES-256-GCM round trip + tamper rejection',
  'Entropy health (monobit + repetition)',
  'Shamir reconstruction (all 3 key pairs)',
  'Key integrity vs. vault public key',
]
const STEPS = ['Insert key A', 'Insert key B', 'Self-test', 'Decrypt', 'Unplug a key', 'Zeroize']

async function api(path, method = 'GET', body) {
  const r = await fetch('/api' + path, { method, headers: { 'content-type': 'application/json' }, body: body ? JSON.stringify(body) : undefined })
  const j = await r.json().catch(() => ({}))
  if (!r.ok) throw new Error(j.error || r.statusText || 'request failed')
  return j
}

function YubiKey({ d, onToggle, disabled }) {
  return (
    <div className={'key' + (d.plugged ? ' on' : '')}>
      <svg viewBox="0 0 120 200" aria-hidden="true">
        <rect x="20" y="10" width="80" height="150" rx="22" className="kbody" />
        <rect x="38" y="150" width="44" height="46" rx="4" className="kgold" />
        <rect x="46" y="160" width="28" height="4" rx="2" className="kslot" />
        <rect x="46" y="170" width="28" height="4" rx="2" className="kslot" />
        <circle cx="60" cy="62" r="20" className="ktouch" />
        <circle cx="60" cy="62" r="9" className="kled" />
      </svg>
      <div className="kmeta">
        <b>{d.serial}</b>
        <span>share #{d.idx + 1} · commit {short(d.commitment, 6)}</span>
        <span className="kstate">{d.plugged ? 'PLUGGED IN · share verified' : 'UNPLUGGED'}</span>
      </div>
      <button role="switch" aria-checked={d.plugged} aria-label={`Plug in ${d.serial}`} disabled={disabled} className="sw" onClick={() => onToggle(d)}>
        <span />
      </button>
    </div>
  )
}

function Block({ e, selected, v, scanning, onSel, nextBad }) {
  const bad = v && !v.ok
  return (
    <div className={`blk ${e.severity.toLowerCase()} ${e.kind === 'ZEROIZED' && e.payload?.verified ? 'wipeok' : ''} ${selected ? 'sel' : ''} ${bad ? 'bad' : v ? 'good' : ''} ${scanning ? 'scan' : ''}`} onClick={() => onSel(e.seq)}>
      <div className="rail"><i className={nextBad ? 'cut' : ''} /></div>
      <div className="bbody">
        <div className="bhead">
          <span className="seq">#{e.seq}</span>
          <span className="kind">{e.kind}</span>
          <span className="time">{new Date(e.ts).toLocaleTimeString()}</span>
          {!v && e.kind === 'ZEROIZED' && e.payload?.verified && <span className="verdict wipetag">wipe verified ✓</span>}
          {v && <span className="verdict">{v.ok ? 'verified' : !v.hash_ok ? 'HASH MISMATCH' : !v.link_ok ? 'LINK BROKEN' : !v.seq_ok ? 'GAP' : 'BAD SIGNATURE'}</span>}
        </div>
        {e.payload?.explanation && <div className="note">{e.payload.explanation}</div>}
        <div className="hashes"><span>hash {short(e.hash)}</span><span>prev {short(e.prev_hash)}</span></div>
        {selected && (
          <div className="detail">
            <pre>{JSON.stringify(e.payload, null, 2)}</pre>
            <div>full hash {e.hash}</div>
            <div>prev hash {e.prev_hash}</div>
            <div>Ed25519 sig {short(e.sig, 20)}</div>
          </div>
        )}
      </div>
    </div>
  )
}

export default function App() {
  const [st, setSt] = useState(null)
  const [log, setLog] = useState([])
  const [down, setDown] = useState(false)
  const [toast, setToast] = useState(null)
  const [busy, setBusy] = useState(false)
  const [phase, setPh] = useState('locked')
  const [bistN, setBistN] = useState(0)
  const [txt, setTxt] = useState('')
  const [sel, setSel] = useState(null)
  const [vmap, setVmap] = useState({})
  const [scan, setScan] = useState(null)
  const [vsum, setVsum] = useState(null)
  const phaseRef = useRef('locked')
  const prev = useRef(false)
  const lastPlain = useRef('')
  const raf = useRef()
  const gen = useRef(0)
  const setPhase = (p) => { phaseRef.current = p; setPh(p) }

  const say = (msg, kind = 'info', ms = 5200) => { setToast({ msg, kind }); setTimeout(() => setToast(null), ms) }

  const morph = useCallback((from, to, ms, glyphs) => new Promise((res) => {
    cancelAnimationFrame(raf.current)
    const t0 = performance.now(), L = Math.max(from.length, to.length)
    const tick = (now) => {
      const p = Math.min(1, (now - t0) / ms), q = p * 1.3
      let o = ''
      for (let j = 0; j < L; j++) {
        const th = j / L
        o += q >= th + 0.3 ? (to[j] ?? '') : q >= th ? glyphs[Math.floor(Math.random() * glyphs.length)] : (from[j] ?? '')
      }
      setTxt(o)
      if (p < 1) raf.current = requestAnimationFrame(tick); else { setTxt(to); res() }
    }
    raf.current = requestAnimationFrame(tick)
  }), [])

  const refresh = useCallback(async () => {
    try {
      const [s, l] = await Promise.all([api('/state'), api('/log')])
      setSt(s); setLog(l); setDown(false)
    } catch { setDown(true) }
  }, [])
  useEffect(() => { refresh(); const t = setInterval(refresh, 1500); return () => clearInterval(t) }, [refresh])

  // Ceremony choreography: reacts to the backend's real state changes.
  useEffect(() => {
    if (!st) return
    const cipher = st.ciphertext.slice(0, st.plain_len).toUpperCase()
    if (st.unlocked && !prev.current) {
      prev.current = true
      lastPlain.current = st.plaintext || ''
      const g = ++gen.current   // a newer ceremony cancels any older animation still running
      ;(async () => {
        setPhase('bist'); setBistN(0)
        for (let k = 1; k <= st.bist.length; k++) { await sleep(520); if (g !== gen.current) return; setBistN(k) }
        await sleep(450)
        if (g !== gen.current) return
        setPhase('decrypting')
        await morph(cipher, st.plaintext || '', 1800, GLYPHS)
        if (g !== gen.current) return
        setPhase('plain')
      })()
    } else if (!st.unlocked && prev.current) {
      prev.current = false
      const g = ++gen.current
      ;(async () => {
        setPhase('zeroizing')
        await morph(lastPlain.current, cipher, 3200, '0░▒▓')
        if (g !== gen.current) return
        lastPlain.current = ''
        setPhase('wiped')
        await sleep(3500)
        if (g !== gen.current) return
        setPhase('locked')
      })()
    } else if (phaseRef.current === 'locked') setTxt(cipher)
  }, [st, morph])

  const act = async (fn, ok) => {
    setBusy(true)
    try { const r = await fn(); if (r && r.devices) setSt(r); if (ok) say(ok); await refresh() }
    catch (e) { say(e.message, 'bad'); await refresh() }
    setBusy(false)
  }

  const toggle = (d) => act(() => api(`/devices/${d.idx}/plug`, 'POST', { plugged: !d.plugged }))
  const verify = async () => {
    setVsum(null); setVmap({})
    try {
      const r = await api('/verify')
      const step = Math.min(110, 2800 / Math.max(1, r.entries.length))
      for (const e of r.entries) { setScan(e.seq); setVmap((m) => ({ ...m, [e.seq]: e })); await sleep(step) }
      setScan(null)
      setVsum(r.ok ? { ok: true, text: `Chain intact: ${r.entries.length} entries, every hash link and signature checks out.` }
                   : { ok: false, text: `Chain broken at entry #${r.first_bad}. Everything before it still verifies; the forged entry cannot be trusted.` })
    } catch (e) { say(e.message, 'bad') }
  }
  const kill = async () => {
    setBusy(true)
    try { await api('/rotate', 'POST', { crash: true }) } catch { /* expected: the backend dies */ }
    say(`Backend killed mid-rotation (simulated power cut). It restarts by itself. The vault stays at v${st.vault_version}, so there is no half-rotated state. In the log, look for CHAOS_CRASH_ARMED, ROTATION_INTENT and ROTATION_RECOVERED.`, 'good', 12000)
    setBusy(false)
    setTimeout(refresh, 3000)
  }
  const tamper = async () => {
    const seq = sel ?? Math.max(1, (st?.log_len || 3) - 1)
    await act(() => api('/chaos/tamper', 'POST', { seq }), `Edited entry #${seq} directly in Postgres as a DB admin. Now verify the chain.`)
    setTimeout(verify, 400)
  }

  if (!st) return <div className="boot">{down ? 'Waiting for the backend…' : 'Loading…'}</div>

  const plugged = st.devices.filter((d) => d.plugged).length
  const bistFailed = !st.unlocked && plugged >= 2 && st.bist && st.bist.some((t) => !t.pass)
  let cur = Math.min(plugged, 1)
  if (plugged >= 2) cur = 2
  if (phase === 'bist') cur = 2
  if (phase === 'decrypting') cur = 3
  if (phase === 'plain') cur = 4
  if (phase === 'zeroizing') cur = 5
  if (phase === 'wiped') cur = 6
  const wipe = st.last_wipe
  const coach = {
    0: ['Plug in your first YubiKey', 'All three keys are unplugged and the vault is sealed. Flip the switch on any key. One key alone can never open it: the secret is split with Shamir 2-of-3.'],
    1: ['One key in. Add a second.', 'Quorum needs any 2 of the 3 keys. Flip a second switch. Each insertion is verified against its commitment and written to the audit log.'],
    2: bistFailed
      ? ['Self-test failed: decryption refused', 'The vault will not open when its built-in self-test fails. The refusal is logged as an alert. The Red team panel has "Inject self-test fault" switched on, which deliberately corrupts the first test. Untick it and the self-test re-runs by itself.']
      : ['Quorum reached. Running the built-in self-test', 'The key was just rebuilt in RAM from two shares. Six tests must all pass before anything is decrypted.'],
    3: ['Self-test passed. Decrypting', 'Ciphertext is being turned into plaintext with a key derived from the reconstructed secret.'],
    4: ['Vault open', 'Read the plaintext. Now either rotate the key (self-test gated, atomic) or unplug any key to drop below quorum and watch memory get zeroized.'],
    5: ['Zeroizing', 'The seed and the plaintext are overwritten in RAM, then every byte is read back to prove it is 0x00. The audit log records the result.'],
    6: wipe?.restart
      ? ['Sealed by the restart', 'The backend crashed (the simulated power cut), so its RAM was released with the process. The vault is still at its old version and every key reads as unplugged. Plug in two keys to open it again. No ZEROIZED entry exists for a crash: a dead process cannot write one.']
      : wipe?.verified
      ? ['Wiped and verified', 'Every byte of the seed and plaintext was overwritten and read back as zero. The green ZEROIZED entry at the top of the log is the record. Plug two keys in to run it again.']
      : ['Wipe could not be verified', 'See the red ZEROIZE_FAILED entry in the log.'],
  }[cur]

  const shown = log.slice(-60).reverse()
  const tests = (i) => {
    if (phase === 'bist') return i < bistN ? st.bist[i] : null
    return st.bist ? st.bist[i] : null
  }
  const sealed = phase === 'locked' || phase === 'zeroizing' || phase === 'wiped'
  const badSeq = (seq) => vmap[seq] && !vmap[seq].ok

  return (
    <div className="app">
      <header>
        <div>
          <h1>YubiVault</h1>
          <p>Turn a 2-of-3 key ceremony into a tamper-evident record. Every step you take below is signed and chained.</p>
        </div>
        <div className="hdr-meta">
          <span>vault key v{st.vault_version} · {short(st.public_key, 10)}</span>
          <span>log head #{st.log_len} · {short(st.log_head, 10)}</span>
        </div>
      </header>

      {down && <div className="banner bad">Backend is down. Docker restarts it automatically. When it returns it reconciles the log (see "Crash recovery" below).</div>}
      {st.note && <div className="banner warn"><b>Crash recovery:</b> {st.note}</div>}
      {toast && <div className={'toast ' + toast.kind}>{toast.msg}</div>}

      <nav className="stepper" aria-label="Ceremony progress">
        {STEPS.map((s, i) => (
          <div key={s} className={'step' + (i < cur ? ' done' : '') + (i === cur ? (bistFailed ? ' fail' : ' now') : '')}><b>{i + 1}</b><span>{s}</span></div>
        ))}
      </nav>
      <div className={'coach' + (bistFailed ? ' fail' : '')}><h2>{coach[0]}</h2><p>{coach[1]}</p></div>

      <main>
        <section className="col">
          <h3>1 · Custodians <small>{plugged} of 3 plugged · need 2</small></h3>
          <div className="keys">{st.devices.map((d) => <YubiKey key={d.idx} d={d} onToggle={toggle} disabled={busy} />)}</div>

          <h3>2 · Vault <small>AES-256-GCM · Ed25519 · v{st.vault_version}</small></h3>
          <div className={`vault ${phase}`}>
            <div className="vhead">
              <span className="badge">{{ locked: 'SEALED', bist: 'TESTING', decrypting: 'DECRYPTING', plain: 'OPEN', zeroizing: 'WIPING', wiped: wipe?.restart ? 'SEALED (RESTART)' : wipe?.verified ? 'WIPED ✓' : 'WIPED ?' }[phase]}</span>
              <span>{sealed ? 'ciphertext (what is stored)' : 'plaintext (only in RAM)'}</span>
            </div>
            <pre className="vtext" aria-live="polite">{txt}</pre>
            <div className="ram">
              {[['reconstructed seed', '32 B'], ['AES-256 key', '32 B'], ['plaintext', st.plain_len + ' B']].map(([n, sz]) => (
                <div key={n} className={'cell ' + (sealed ? (wipe?.verified && phase !== 'zeroizing' ? 'zero ok' : 'zero') : 'live')}><span>{n}</span><code>{sealed ? (wipe?.verified && phase !== 'zeroizing' ? '00 00 00 00 ✓' : '00 00 00 00') : '▮▮▮▮ ▮▮▮▮'}</code><em>{sz}</em></div>
              ))}
            </div>
            {phase === 'plain' && <div className="proof good">✓ You can read this because the built-in self-test passed first: 6 of 6 tests (log entry BIST_PASSED). If any test fails, this text stays encrypted.</div>}
            {phase === 'zeroizing' && <div className="proof">Wiping the buffers, then reading every byte back to check it is 0x00…</div>}
            {(phase === 'wiped' || phase === 'locked') && wipe && wipe.restart && (
              <div className="proof">Backend restarted after a crash: RAM was lost with the process, the vault is sealed, and nothing is held in memory. (No wipe to verify.)</div>
            )}
            {(phase === 'wiped' || phase === 'locked') && wipe && !wipe.restart && (
              <div className={'proof ' + (wipe.verified ? 'good' : 'bad')}>
                {wipe.verified
                  ? `✓ Wipe verified: ${wipe.seed_bytes} seed bytes and ${wipe.plaintext_bytes} plaintext bytes were overwritten, then read back as all 0x00 (log entry ZEROIZED).`
                  : '✗ Wipe NOT verified: a byte read back non-zero (log entry ZEROIZE_FAILED).'}
                <small>Not covered: {wipe.not_covered}.</small>
              </div>
            )}
          </div>

          <h3>3 · Built-in self-test <small>must pass before any decrypt or rotation</small></h3>
          <ul className="bist">
            {BIST_NAMES.map((n, i) => {
              const t = tests(i)
              const running = phase === 'bist' && i === bistN
              return (
                <li key={n} className={t ? (t.pass ? 'pass' : 'fail') : running ? 'run' : ''}>
                  <i>{t ? (t.pass ? '✓' : '✗') : running ? '◌' : '○'}</i>
                  <span>{n}</span><em>{t ? t.detail : running ? 'running…' : 'waiting for quorum'}</em>
                </li>
              )
            })}
          </ul>
          {bistFailed && <button className="btn" disabled={busy} onClick={() => act(() => api('/evaluate', 'POST', {}), 'Re-evaluated.')}>Retry self-test</button>}

          <h3>4 · Key rotation <small>self-test gated, atomic</small></h3>
          <div className="panel">
            <button className="btn primary" disabled={busy || !st.unlocked} onClick={() => act(() => api('/rotate', 'POST', { crash: false }), 'Rotated. New key, new shares, and the log entry committed in one transaction.')}>
              Rotate vault key to v{st.vault_version + 1}
            </button>
            <p className="hint">{st.unlocked ? 'Runs the self-test again, makes a new key, re-splits it, re-encrypts, and signs the handover with both keys. All or nothing: you can test a crash in the Red team panel.' : 'Open the vault first (2 keys plugged in, self-test passed).'}</p>
          </div>
        </section>

        <section className="col">
          <h3>5 · Audit log <small>{st.log_len} entries · signed + hash-chained</small></h3>
          <div className="panel row">
            <button className="btn primary" onClick={verify}>Verify chain</button>
            <span className="hint">Walks every entry: recomputes the hash, checks the link to the previous entry and the Ed25519 signature.</span>
          </div>
          {vsum && <div className={'banner ' + (vsum.ok ? 'good' : 'bad')}>{vsum.text}</div>}
          <div className="chain">
            {shown.map((e, idx) => (
              <Block key={e.seq} e={e} selected={sel === e.seq} v={vmap[e.seq]} scanning={scan === e.seq} onSel={(s) => setSel(sel === s ? null : s)}
                nextBad={idx > 0 && vmap[shown[idx - 1].seq] && !vmap[shown[idx - 1].seq].link_ok} />
            ))}
          </div>
          <p className="hint">Click an entry to see its evidence. Audit public key {short(st.audit_public_key, 10)}.</p>

          <h3>6 · Red team <small>attack your own log</small></h3>
          <div className="panel stack">
            <button className="btn" disabled={busy} onClick={() => act(async () => { const r = await api('/chaos/try-update', 'POST', {}); say('Postgres refused: ' + r.database_said, 'good') }, null)}>Edit a log row (blocked by DB trigger)</button>
            <button className="btn danger" disabled={busy} onClick={tamper}>Forge entry {sel ? '#' + sel : '(latest − 1)'} as a DB admin, then verify</button>
            <button className="btn" disabled={busy} onClick={() => act(() => api('/chaos/bad-share/0', 'POST', {}), 'A tampered share was refused (commitment mismatch) and logged.')}>Present a tampered share</button>
            <label className="chk"><input type="checkbox" checked={st.inject_fault} onChange={(e) => act(() => api('/chaos/bist-fault', 'POST', { on: e.target.checked }))} /> Inject self-test fault (next quorum will be refused)</label>
            <button className="btn danger" disabled={busy || !st.unlocked} onClick={kill}>Kill the backend mid-rotation (power-cut test)</button>
            <p className="hint"><b>What this does:</b> it simulates a power cut during a key rotation. The backend dies after writing the new key but before the database commits, so PostgreSQL throws the whole change away. The vault stays at the old version, so there is no half-rotated state. It exists to demonstrate the atomicity claim, and it only works while the vault is open{st.unlocked ? '' : ' (unlock it first: plug in 2 keys)'}.</p>
          </div>

          <h3>What is logged <small>and what never is</small></h3>
          <div className="panel two">
            <div><b className="g">Logged</b><ul><li>device serial, share index</li><li>share commitment (a hash)</li><li>quorum, each self-test verdict</li><li>decrypt, zeroize, rotation intent and outcome</li><li>every refusal and alert</li></ul></div>
            <div><b className="r">Never logged</b><ul><li>key shares</li><li>seed / private key</li><li>AES key</li><li>plaintext</li></ul></div>
          </div>
        </section>
      </main>
    </div>
  )
}
