// Clicking what is seen, at its position on the screenshot, like a person does.
// Until 2026-12-23 a button missing from our list of controls could not be
// clicked at all. The list is only a help now.
//
// The stops stay: whatever lies under the point is read first, and its name goes
// through the same checks as any other click (paying, deleting, signing out,
// creating accounts).
//
// Positions are pixels of the screenshot. That only holds while Claude gets the
// picture unshrunk: at most 1568 pixels a side and 1568 squares of 28x28
// (1280x800 and 1560x770 fit; 1600x1000 does not).

import { focusedFrame } from './deep-look.js';

const clip = (s, n) => String(s ?? '').replace(/\s+/g, ' ').trim().slice(0, n);

export const fitsUnshrunk = ({ width, height }) => {
  const w = Math.ceil(width / 28), h = Math.ceil(height / 28);
  return w * 28 <= 1568 && h * 28 <= 1568 && w * h <= 1568;
};

// Runs in the page: what would a click here hit?
export function underPointInPage({ x, y }) {
  const clean = (v, n) => String(v || '').replace(/\s+/g, ' ').trim().slice(0, n);
  let el = document.elementFromPoint(x, y);
  while (el && el.shadowRoot) { const deeper = el.shadowRoot.elementFromPoint(x, y); if (!deeper || deeper === el) break; el = deeper; }
  if (!el) return null;
  const up = (e) => e.parentElement || (e.getRootNode && e.getRootNode().host) || null;
  const isControl = (e) => e.matches('a,button,input,select,textarea,summary,label,option,[role=button],[role=link],[role=menuitem],[role=tab],[role=option],[role=checkbox],[role=radio],[role=switch],[role=combobox],[onclick],[contenteditable=true],[tabindex]:not([tabindex="-1"])');
  let ctl = null;
  for (let e = el; e && e !== document.body && e !== document.documentElement; e = up(e)) if (isControl(e)) { ctl = e; break; }
  // Only looks clickable: the outermost element of the part with the hand cursor.
  if (!ctl && getComputedStyle(el).cursor === 'pointer') { ctl = el; for (let p = up(el); p && p !== document.body && getComputedStyle(p).cursor === 'pointer'; p = up(p)) ctl = p; }
  const it = ctl || el;
  const tag = it.tagName.toLowerCase(), type = (it.getAttribute('type') || '').toLowerCase();
  const field = tag === 'textarea' || tag === 'select' || it.isContentEditable || (tag === 'input' && !['submit', 'button', 'reset', 'image', 'checkbox', 'radio', 'file'].includes(type));
  const pic = it.querySelector && it.querySelector('img[alt]:not([alt=""]), svg title, [aria-label], [title]');
  let name = clean(it.getAttribute('aria-label') || (it.labels && it.labels[0] && it.labels[0].textContent), 80);
  if (!name && tag === 'input' && type === 'file') name = 'Choose file';
  if (!name && !field) name = clean(it.innerText || (tag === 'input' ? it.value : '') || it.getAttribute('title') || it.getAttribute('alt'), 80);
  if (!name) name = clean(it.getAttribute('placeholder') || it.getAttribute('title') || it.getAttribute('name'), 80);
  if (!name && pic) name = clean(pic.getAttribute('alt') || pic.getAttribute('aria-label') || pic.getAttribute('title') || pic.textContent, 80);
  // What the makers called it: an icon without a name is often class="icon-trash".
  const hints = [];
  for (const e of [it, el, ...(it.querySelectorAll ? [...it.querySelectorAll('*')].slice(0, 12) : [])]) {
    for (const a of ['id', 'class', 'title', 'data-testid', 'data-test', 'data-icon', 'data-action', 'href', 'xlink:href', 'src']) { const v = e.getAttribute && e.getAttribute(a); if (v && v.length < 300 && !v.startsWith('data:')) hints.push(v); }
  }
  return { name, control: !!ctl, field, frame: tag === 'iframe', disabled: !!it.disabled, hints: hints.join(' ').slice(0, 1500) };
}

export async function lookAt(page, x, y) {
  const px = Math.round(Number(x)), py = Math.round(Number(y));
  const size = page.viewportSize() || { width: 1280, height: 800 };
  if (!Number.isFinite(px) || !Number.isFinite(py) || px < 0 || py < 0 || px >= size.width || py >= size.height) return null;
  let u = await page.evaluate(underPointInPage, { x: px, y: py }).catch(() => null);
  // A page inside the page: what lies under the point in there, up to three deep.
  let f = page.mainFrame(), fx = px, fy = py;
  for (let i = 0; u?.frame && i < 3; i++) {
    const el = (await f.evaluateHandle(([x, y]) => document.elementFromPoint(x, y), [fx, fy]).catch(() => null))?.asElement();
    const inner = await el?.contentFrame().catch(() => null);
    if (!inner) break;
    const at = await el.evaluate((e) => { const r = e.getBoundingClientRect(); return [r.left + e.clientLeft, r.top + e.clientTop]; }).catch(() => null);
    if (!at) break;
    f = inner; fx -= at[0]; fy -= at[1];
    const deeper = await f.evaluate(underPointInPage, { x: fx, y: fy }).catch(() => null);
    if (!deeper) break;
    u = { ...deeper, inFrame: true };
  }
  return u ? { ...u, x: px, y: py } : null;
}

// Does an icon remove something, by how its makers or the tester call it? Asked
// only for a control without a readable name; a name is judged as a name.
const REMOVES = /\b(delete|deleted|trash|trashcan|remove|removes|destroy|erase|garbage|bin|dustbin|borrar|eliminar|papelera|l[oö]schen|supprimer|elimina|excluir)\b/i;
export function removesBySight(under, what) {
  if (under?.name) return false;
  const words = String(under?.hints || '').replace(/([a-z])([A-Z])/g, '$1 $2').replace(/[^\p{L}]+/gu, ' ');
  return REMOVES.test(words) || REMOVES.test(String(what || ''));
}

// → { ok, name, deleting }. With mayDelete false, a control nobody can name gets
// one more safety net: a request to delete something is stopped before it is sent.
export async function clickAt(page, under, { mayDelete = false, double = false } = {}) {
  let deleting = false;
  const net = (route) => { if (route.request().method() === 'DELETE') { deleting = true; return route.abort().catch(() => {}); } return route.fallback().catch(() => {}); };
  const guard = !mayDelete && !under.name;
  try {
    if (guard) await page.route('**/*', net);
    await page.mouse.move(under.x, under.y);
    await (double ? page.mouse.dblclick(under.x, under.y) : page.mouse.click(under.x, under.y));
    if (guard) await page.waitForTimeout(1200);
    return { ok: true, name: under.name, deleting };
  } catch (e) {
    return { ok: false, name: under.name, deleting, why: clip(e.message, 120) };
  } finally {
    if (guard) await page.unroute('**/*', net).catch(() => {});
  }
}

// Where something with this name stands on the page now, for a double click by name.
export async function placeOf(page, name) {
  const n = String(name || '').trim(); if (!n) return null;
  for (const l of [page.getByRole('button', { name: n, exact: true }), page.getByRole('button', { name: n }), page.getByText(n, { exact: true }), page.getByText(n)]) {
    for (const e of (await l.all().catch(() => [])).slice(0, 6)) {
      if (!await e.isVisible().catch(() => false)) continue;
      await e.scrollIntoViewIfNeeded({ timeout: 2000 }).catch(() => {});
      const b = await e.boundingBox().catch(() => null);
      if (b) return { x: b.x + b.width / 2, y: b.y + b.height / 2 };
    }
  }
  return null;
}

export const NOTHING_THERE = 'That position is not on the screenshot. Give x and y in pixels of the screenshot, from its top left corner.';

// Types where the cursor stands, after a box was clicked by its position.
export async function typeHere(page, text, { allowPassword = false } = {}) {
  const frame = await focusedFrame(page);
  const box = await frame.evaluate(() => {
    let a = document.activeElement; while (a && a.shadowRoot && a.shadowRoot.activeElement) a = a.shadowRoot.activeElement;
    if (!a || !(a.isContentEditable || /^(INPUT|TEXTAREA)$/.test(a.tagName)) || ['checkbox', 'radio', 'submit', 'button', 'file'].includes(a.type)) return null;
    return { password: a.type === 'password' };
  }).catch(() => null);
  if (!box) return { ok: false, said: 'The cursor is not in a box. Click the box first, by its position.' };
  if (box.password && !allowPassword) return { ok: false, refused: true, said: 'That is a password box. Never type a password you were not given.' };
  await page.keyboard.press('ControlOrMeta+A').catch(() => {});
  await page.keyboard.type(String(text ?? ''), { delay: 25 });
  const holds = box.password ? '(a password)' : await frame.evaluate(() => { let a = document.activeElement; while (a && a.shadowRoot && a.shadowRoot.activeElement) a = a.shadowRoot.activeElement; return a ? ('value' in a ? a.value : a.textContent) : ''; }).catch(() => '');
  return { ok: true, said: `Typed. The box now holds "${clip(holds, 80)}".` };
}
