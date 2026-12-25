// What is REALLY on the page, instead of what the tester remembers doing.
// Each rule comes from a run that got stuck in the 2026-12-22 benchmark.

const norm = (s) => String(s ?? '').replace(/\s+/g, ' ').trim().toLowerCase();

// ── is the control within reach right now? ───────────────────
// Runs in the page. Escape before a click closes open menus: the currency menu
// opened, Escape shut it, and "Euro" was clicked 9 times without effect. When the
// thing to click can be clicked as the page stands, nothing is pressed first.
export function withinReachInPage(label) {
  const clean = (s) => (s || '').replace(/\s+/g, ' ').trim().toLowerCase();
  const want = clean(label);
  if (!want) return false;
  const sel = 'a,button,input[type=submit],input[type=button],label,li,option,[role=button],[role=link],[role=menuitem],[role=menuitemradio],[role=option],[role=tab],[onclick],[data-value]';
  for (const e of document.querySelectorAll(sel)) {
    const names = [e.getAttribute('aria-label'), e.getAttribute('title'), e.tagName === 'INPUT' ? e.value : e.innerText].map(clean).filter(Boolean);
    if (!names.some((n) => n === want || (n.length <= want.length + 4 && n.includes(want)))) continue;
    const r = e.getBoundingClientRect();
    if (r.width < 1 || r.height < 1) continue;
    const x = r.left + r.width / 2, y = r.top + r.height / 2;
    if (x < 0 || y < 0 || x > innerWidth || y > innerHeight) continue;
    const top = document.elementFromPoint(x, y);
    if (top && (e === top || e.contains(top) || top.contains(e))) return true;
  }
  return false;
}

// ── did the page change? ─────────────────────────────────────
// Everything a customer could notice: address, text, what boxes hold, ticks,
// what is open or selected, where the cursor stands. The text used to be compared
// by length only, so "1" becoming "2" counted as nothing.
export function pageStateInPage() {
  const shown = (e) => e.getClientRects().length > 0;
  const boxes = [...document.querySelectorAll('input:not([type=hidden]),select,textarea')].filter(shown)
    .map((e) => (e.type === 'checkbox' || e.type === 'radio' ? (e.checked ? '1' : '0') : e.type === 'password' ? String((e.value || '').length) : e.value)).join('\u0001');
  const marks = [...document.querySelectorAll('[aria-checked],[aria-expanded],[aria-selected],[aria-pressed],[aria-current],[aria-invalid],button,a,li,[role=button]')].filter(shown)
    .map((e) => ['aria-checked', 'aria-expanded', 'aria-selected', 'aria-pressed', 'aria-current', 'aria-invalid'].map((a) => e.getAttribute(a) || '').join() + (e.disabled ? 'd' : '') + (typeof e.className === 'string' ? e.className.replace(/\b(hover|focus|active|ripple)\S*/gi, '') : '')).join('|');
  const a = document.activeElement;
  const cursor = a && /^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName) ? [...document.querySelectorAll('input,textarea,select')].indexOf(a) : '';
  return JSON.stringify([location.href, document.body?.innerText || '', boxes, document.querySelectorAll('*').length, marks, cursor]);
}

// Only what a customer sees without it being text: ticks, what boxes hold, what is
// open or chosen. "Check All" ticked three boxes and was called a dead button,
// because only the words of the page were compared (2026-12-25: 30 steps, EUR 1.93).
export function ticksInPage() {
  const shown = (e) => e.getClientRects().length > 0;
  return JSON.stringify([
    // The box itself can be hidden behind a drawn one: its tick counts either way.
    [...document.querySelectorAll('input[type=checkbox],input[type=radio]')].map((e) => (e.checked ? 1 : 0)),
    [...document.querySelectorAll('input:not([type=hidden]):not([type=checkbox]):not([type=radio]),select,textarea')].filter(shown).map((e) => (e.type === 'password' ? String(e.value || '').length : e.value)),
    [...document.querySelectorAll('[aria-checked],[aria-expanded],[aria-selected],[aria-pressed]')].filter(shown).map((e) => ['aria-checked', 'aria-expanded', 'aria-selected', 'aria-pressed'].map((a) => e.getAttribute(a) || '').join()),
  ]);
}

// ── what does the box hold? ──────────────────────────────────
// Runs in the page: the values of every visible box answering to this name.
export function boxValuesInPage(field) {
  const clean = (s) => (s || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim();
  const want = clean(field);
  if (!want) return null;
  const out = [];
  for (const e of document.querySelectorAll('input:not([type=hidden]):not([type=checkbox]):not([type=radio]):not([type=submit]):not([type=button]),textarea,[contenteditable=true]')) {
    if (!e.getClientRects().length) continue;
    const names = [e.id, e.name, e.getAttribute('placeholder'), e.getAttribute('aria-label'), ...(e.labels ? [...e.labels].map((l) => l.textContent) : [])].map(clean).filter(Boolean);
    if (names.some((n) => n === want || n.includes(want))) out.push('value' in e ? e.value : e.textContent);
  }
  return out.length ? out : null;
}

// "600 123 456" typed as 600123456 is the same value; an emptied box is not.
export function sameValue(held, typed) {
  if (norm(held) === norm(typed)) return true;
  const plain = (s) => norm(s).replace(/[^\p{L}\p{N}]/gu, '');
  return !!plain(typed) && plain(held) === plain(typed);
}

// true = still in the box, false = the box holds something else, null = no such box
export async function boxHolds(page, field, value) {
  const vals = await page.evaluate(boxValuesInPage, String(field || '')).catch(() => null);
  if (!vals) return null;
  return vals.some((v) => sameValue(v, value));
}

// After a fill: does the box the cursor is in really hold it? If not, type it key
// by key once. → '' or a sentence for the tester.
export async function confirmTyped(page, value) {
  const read = () => page.evaluate(() => {
    const e = document.activeElement;
    return e && /^(INPUT|TEXTAREA)$/.test(e.tagName) && e.type !== 'password' ? { v: e.value } : null;   // a password is never read back
  }).catch(() => null);
  await page.waitForTimeout(200);
  let now = await read();
  if (!now || sameValue(now.v, value)) return '';
  await page.keyboard.press('ControlOrMeta+A').catch(() => {});
  await page.keyboard.type(String(value), { delay: 40 }).catch(() => {});
  await page.waitForTimeout(300);
  now = await read();
  if (!now || sameValue(now.v, value)) return '';
  return ` — but the box now holds "${String(now.v).slice(0, 60)}", not what was typed`;
}

// ── should Enter be pressed after typing? ────────────────────
// Runs in the page on the box just filled. Enter commits a lone "add an item"
// box. With a button beside it, the button is how a customer sends it: on the UI
// Testing Playground Enter reloaded the page and emptied the box.
export function wantsEnterInPage() {
  const el = document.activeElement;
  if (!el || !/^(INPUT|TEXTAREA)$/.test(el.tagName)) return false;
  if (el.tagName === 'INPUT' && !['text', 'search', 'url', 'tel', ''].includes((el.getAttribute('type') || 'text').toLowerCase())) return false;
  const meta = [el.getAttribute('placeholder'), el.getAttribute('aria-label'), el.name, el.id].join(' ').toLowerCase();
  if (/buscar|search|chercher|suchen|zoeken|cerca|pesquisar|szukaj|filtr/.test(meta)) return false;   // a live filter
  const shown = (e) => e.getClientRects().length > 0;
  const buttons = 'button,input[type=submit],input[type=button],input[type=image],[role=button]';
  const scope = el.closest('form') || el.parentElement?.parentElement || el.parentElement || document.body;
  const near = el.closest('form') || el.parentElement || document.body;
  if ([...near.querySelectorAll(buttons)].some(shown)) return false;
  if (/what needs to be done|add (a |an )?(to-?do|task|item|tag|label|note|comment|skill|row)|new (item|task|to-?do|tag|entry|row)|press enter|type.*enter|añadir|agregar|nueva? tarea|nuevo elemento|neue aufgabe|ajouter/.test(meta)) return true;
  const boxes = scope.querySelectorAll('input:not([type=hidden]):not([type=checkbox]):not([type=radio]):not([type=submit]):not([type=button]),textarea');
  return boxes.length === 1 && ![...scope.querySelectorAll(buttons)].some(shown);
}

// ── going in circles ─────────────────────────────────────────
// steps: [{ sig, state }], newest last; state = a short hash of the page after the
// step. The same 1–6 actions done `rounds` times in a row, and the last round led
// to no page that was not already seen = no progress.
export function goingInCircles(steps, rounds = 3) {
  for (let len = 1; len <= 6; len++) {
    const need = len * rounds;
    if (steps.length < need) break;
    const tail = steps.slice(-need);
    if (!tail.every((s, i) => s.sig === tail[i % len].sig)) continue;
    const before = new Set(tail.slice(0, -len).map((s) => s.state));
    if (tail.slice(-len).every((s) => before.has(s.state))) return tail.slice(0, len).map((s) => s.sig);
  }
  return null;
}

// A click that opened a page of the same app in a new tab: a customer goes on
// there, so the tester does too (Hotel Planisphere 2026-12-23: "Reserve room"
// opened a tab nobody looked at, and it was clicked 5 times). Other sites'
// tabs are left alone. Returns the address it followed, or ''.
export async function followNewTab(page, tabsBefore) {
  const tabs = page.context().pages();
  const tab = tabs[tabs.length - 1];
  if (tabs.length <= tabsBefore || tab === page || tab.isClosed()) return '';
  await tab.waitForLoadState('domcontentloaded', { timeout: 8000 }).catch(() => {});
  const url = tab.url();
  try { if (new URL(url).host !== new URL(page.url()).host) return ''; } catch { return ''; }
  await tab.close().catch(() => {});
  await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 20000 }).catch(() => {});
  await page.waitForTimeout(800);
  return url;
}

// Boxes by their hint text. Some apps put the same hint on the frame around the
// box as well; the frame cannot be typed in (Kanban 2026-12-23: 15 failed tries).
export const byHint = (page, hint) => page.getByPlaceholder(hint).and(page.locator('input, textarea, [contenteditable=true], [contenteditable=""]'));
