// Runs INSIDE the page (page.evaluate): it must not use anything outside its
// own body. Finds the native <select> a trigger text means and the option to
// pick; the chosen select gets data-tp-nselect. Returns { value, text },
// { available } when the option is not in it, or null when no select matches.
//
// A select wrapped in its own label (<label>Room<select></label>) has no
// "for": looking upwards for "a label" found the FIRST field's label for every
// field of the form, so "Which room?" was answered in "Would you stay?"
// (beblush.es 2026-12-22). The browser knows the real label: select.labels.
export function pickNativeSelect({ label, want, anyMode, ctx }) {
  const STOP = new Set(['select','selecciona','seleccionar','seleccione','choose','elegir','elige','elija','escoge','escoger','wählen','auswählen','scegli','choisir','sélectionner','the','a','an','un','una','el','la','los','las','de','del','dropdown','field','campo','menu','list','lista','please','por','favor','from','to','in']);
  const toks = s => (s || '').toLowerCase().replace(/[^a-záéíóúñü\s]/gi,' ').split(/\s+/).filter(w => w && !STOP.has(w));
  const norm = s => (s || '').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
  const isPlaceholder = (o) => o.value === '' || /seleccion|select|choose|choisir|--|elij|elig|escog|auswäh/i.test((o.textContent||'').trim());
  // A wrapping label's text without the options of the select inside it.
  const labelText = (l) => { const c = l.cloneNode(true); c.querySelectorAll('select, input, textarea, button').forEach(x => x.remove()); return (c.textContent || '').trim(); };
  const labelOf = (s) => {
    const own = [...(s.labels || [])].map(labelText).filter(Boolean).join(' ');
    if (own) return own;
    const by = (s.getAttribute('aria-labelledby') || '').split(/\s+/).filter(Boolean).map(id => (document.getElementById(id) || {}).textContent || '').join(' ').trim();
    if (by) return by;
    if (s.getAttribute('aria-label')) return s.getAttribute('aria-label');
    // Not tied to any label: the nearest one in the same field group, but never
    // one that belongs to another control.
    let g = s.parentElement;
    for (let d = 0; d < 2 && g; d++, g = g.parentElement) {
      const l = [...g.querySelectorAll('label')].find(x => (!x.control || x.control === s) && labelText(x));
      if (l) return labelText(l);
    }
    return '';
  };
  let selects = [...document.querySelectorAll('select')].filter(s => !s.disabled && s.offsetParent !== null && s.options.length);
  // A named item ("[Ciotola in maiolica]"): only the select picked for it.
  if (ctx) { const mine = selects.filter((s) => s.hasAttribute('data-tp-pick')); if (mine.length) selects = mine; }
  if (!selects.length) return null;
  const w = (want || '').toLowerCase().trim();
  const wantToks = toks(label);
  let best = null, bestScore = -1;
  for (const s of selects) {
    const lab = labelOf(s);
    const hay = new Set(toks(lab));
    for (const o of s.options) toks(o.textContent).forEach(t => hay.add(t));
    let score = wantToks.filter(t => hay.has(t)).length;
    if (norm(lab) && norm(lab) === norm(label)) score += 100;   // named exactly
    // Between equals, the one that has the wanted option.
    else if (score > 0 && w && [...s.options].some(o => (o.textContent || '').toLowerCase().trim() === w)) score += 0.5;
    if (score > bestScore) { bestScore = score; best = s; }
  }
  // No token signal from the trigger text → only proceed when there's exactly
  // one real select on screen, so we never hijack an unrelated one.
  if (bestScore <= 0) { if (selects.length === 1) best = selects[0]; else return null; }
  if (!best) return null;
  const real = [...best.options].filter(o => !isPlaceholder(o));
  if (!real.length) return null;
  let chosen = null;
  if (anyMode) {
    chosen = real[0];
  } else {
    chosen = real.find(o => (o.textContent || '').toLowerCase().trim() === w)
          || real.find(o => (o.value || '').toLowerCase().trim() === w)
          || real.find(o => { const t = (o.textContent || '').toLowerCase().trim(); return t && (t.includes(w) || w.includes(t)); });
    if (!chosen) {
      const wt = new Set(w.replace(/[^a-z0-9áéíóúñü ]/gi,' ').split(/\s+/).filter(x => x.length > 2));
      let bo = null, bs = 0;
      for (const o of real) { const tt = (o.textContent || '').toLowerCase().replace(/[^a-z0-9áéíóúñü ]/gi,' ').split(/\s+/); const sc = tt.filter(x => wt.has(x)).length; if (sc > bs) { bs = sc; bo = o; } }
      chosen = bo;
    }
  }
  if (!chosen) return { available: real.map(o => (o.textContent || '').trim()).filter(Boolean).slice(0, 25) };
  best.setAttribute('data-tp-nselect', '1');
  return { value: chosen.value || null, text: (chosen.textContent || '').trim() };
}
