// The second tester. Before a problem is reported, or a run ends without a clear
// answer, the customer's request is done again from a fresh page, up to 5 times,
// each time operated differently. 2026-12-22: 4 of 20 apps got a "high confidence"
// bug, with a fix to paste, for something TestPilot itself had done wrong.
//
// It is independent of the first tester on purpose: it does not look controls up
// by their text. It numbers what is really on the page and works those elements
// directly, so a mistake in the first tester's clicking cannot repeat here.
//
//   BROKEN counts only with words that are really on the page, and only when two
//   tries, operated differently, agree.
//   WORKS  counts only with words that were really on the page. When the first
//   tester quoted the fault from the page, one WORKS is not enough: two are needed,
//   and a try that saw those same words has to say why they are right (2026-12-24:
//   "2: Too high!" was seen, forgotten, and reported as "everything worked").
//   Anything else is UNSURE. After 5 tries the report says so.
//
// Since 2026-12-25 a "works" of the first tester is checked the same way: shoes
// sorted $33 ... $200, $62 and a limit nobody tried were both reported as working,
// because only problems were looked at twice. No independent "works" within 3 tries
// (and nothing broken either) is reported as unsure.

import { parseJsonAnswer, userGoal } from './ai-judge.js';
import { HOW_TO_WORK, HOW_TO_JUDGE, todayLine } from './tester-guide.js';
import { lookAt, clickAt, typeHere, removesBySight, NOTHING_THERE } from './by-sight.js';
import { framesText, inFrames, readAround } from './deep-look.js';
import { ticksInPage } from './page-truth.js';
import { classifyFailure, Category, Confidence } from '../routes/classify.js';

export const MAX_TRIES = 5;
export const MAX_SECOND_LOOKS = 3;
const MAX_TURNS = 18;
const clip = (s, n) => String(s ?? '').replace(/\s+/g, ' ').trim().slice(0, n);
const norm = (s) => String(s ?? '').replace(/\s+/g, ' ').trim().toLowerCase();

export const STYLES = [
  { name: 'mouse', tip: 'Work normally, like a customer with a mouse.' },
  { name: 'keyboard', tip: 'Buttons and links are operated with the keyboard in this try.', keyboard: true },
  { name: 'slow', tip: 'Every action is done slowly in this try, with extra time for the page to react.', slow: true },
  { name: 'other route', tip: 'Reach the same goal by a different route than the obvious one: another menu, link or button.' },
  { name: 'large screen', tip: 'This try uses a wider window. Look for controls you may not have seen before.', viewport: { width: 1560, height: 770 }, slow: true },
];

// ── the decision ─────────────────────────────────────────────
// tries: [{ verdict }] so far → 'BUG' | 'WORKS' | 'UNSURE' | 'DOWN' | null (go on)
// proof: the first tester's claim quotes words that really were on the page.
export function decide(tries, max = MAX_TRIES, proof = false) {
  const n = (v) => tries.filter((t) => t.verdict === v).length;
  if (n('DOWN')) return 'DOWN';
  if (n('BROKEN') >= 2) return 'BUG';
  if (n('BROKEN') === 0 && !proof && tries.some((t) => t.verdict === 'WORKS' && !t.contested)) return 'WORKS';
  if (n('WORKS') >= 2) return 'WORKS';
  return tries.length >= max ? 'UNSURE' : null;
}

// The words a verdict rests on must really have been on the page.
export function quoteIsReal(quote, seen) {
  const q = norm(quote);
  if (q.length < 2) return false;
  const hay = norm(seen);
  if (hay.includes(q)) return true;
  // Several short quotes joined ("$48.41 ... $38.51"): every piece must be there.
  const parts = q.split(/\s*(?:\.\.\.|…|\||;)\s*/).filter((p) => p.length > 1);
  return parts.length > 1 && parts.every((p) => hay.includes(p));
}

// The page's words a claim rests on: what stands between quotation marks.
export function quotedWords(claim) {
  const out = [];
  for (const m of String(claim || '').matchAll(/"([^"]{1,160})"|“([^”]{1,160})”|(?<![\p{L}\p{N}])'([^']{1,160})'(?![\p{L}\p{N}])/gu)) out.push(norm(m[1] || m[2] || m[3]));
  return [...new Set(out)].filter((q) => q.length >= 4);   // "2" or "OK" is on every page
}
// Did the first tester's own steps show those words?
export function claimHasProof(claim, steps) {
  const shown = norm((steps || []).map((s) => (typeof s.shows === 'string' ? s.shows : JSON.stringify(s.shows || ''))).join('\n'));
  return !!shown && quotedWords(claim).some((q) => shown.includes(q));
}
// The moment in this try when the page said what the claim calls wrong.
export function momentOf(claim, moments) {
  const words = quotedWords(claim);
  return moments.find((m) => words.some((q) => norm(m.text).includes(q))) || null;
}

// Two descriptions of one fault. 2026-12-24: "the answer is not 9" and "the answer
// is 63 instead of 9" were checked twice, paid twice and listed twice.
const wordsOf = (s) => norm(s).match(/[\p{L}\p{N}$€]+(?:[.,:%-][\p{L}\p{N}]+)*/gu) || [];
const SMALL = /^(the|a|an|of|to|and|in|on|as|is|it|for|with|instead|this|that|page|should|show|shows|but|does|not)$/;
export function sameProblem(claim, firstClaim, found) {
  // A quote can have pieces: "abcdefgh | Valid Value" (one fault listed three times, 2026-12-25).
  const pieces = String(found?.quote || '').split(/\s*(?:\.\.\.|…|\||;)\s*/).map((p) => wordsOf(p).join(' ')).filter(Boolean);
  if (!pieces.length || !pieces.every((p) => ` ${wordsOf(claim).join(' ')} `.includes(` ${p} `))) return false;
  const a = new Set(wordsOf(claim).filter((w) => !SMALL.test(w))), b = new Set(wordsOf(firstClaim).filter((w) => !SMALL.test(w)));
  if (a.size < 3 || b.size < 3) return false;
  return [...a].filter((w) => b.has(w)).length / Math.min(a.size, b.size) >= 0.5;
}

// The pieces of a quote that are not there, to tell the tester which to correct.
export function quoteMisses(quote, seen) {
  const parts = norm(quote).split(/\s*(?:\.\.\.|…|\||;)\s*/).filter((p) => p.length > 1);
  return parts.filter((p) => !norm(seen).includes(p));
}

export function settleTry(answer, { textNow, textSeen, lastActionFailed }) {
  const v = String(answer?.verdict || '').toUpperCase();
  const base = { why: clip(answer?.why, 400), quote: clip(answer?.quote, 200), ...(clip(answer?.differs, 300).length > 8 ? { differs: clip(answer.differs, 300) } : {}) };
  if (v === 'WORKS') return quoteIsReal(answer.quote, textSeen) ? { verdict: 'WORKS', ...base } : { verdict: 'UNSURE', ...base, note: 'the proof was not on the page' };
  if (v === 'BROKEN') {
    if (lastActionFailed) return { verdict: 'UNSURE', ...base, note: 'the last action did not go through' };
    return quoteIsReal(answer.quote, textNow) ? { verdict: 'BROKEN', ...base } : { verdict: 'UNSURE', ...base, note: 'the proof was not on the page' };
  }
  return { verdict: 'UNSURE', ...base };
}

// ── looking at the page ──────────────────────────────────────
// Runs in the page: numbers every control a customer could use.
export function listControls() {
  const clean = (v, n) => String(v || '').replace(/\s+/g, ' ').trim().slice(0, n);
  document.querySelectorAll('[data-tp-n]').forEach((e) => e.removeAttribute('data-tp-n'));
  const shown = (e) => {
    const r = e.getBoundingClientRect(), s = getComputedStyle(e);
    return r.width > 1 && r.height > 1 && s.visibility !== 'hidden' && s.display !== 'none' && Number(s.opacity) !== 0;
  };
  const sel = 'a[href],button,input:not([type=hidden]),select,textarea,summary,[role=button],[role=link],[role=menuitem],[role=tab],[role=option],[role=checkbox],[role=radio],[role=switch],[role=combobox],[contenteditable=true],[onclick],[tabindex]:not([tabindex="-1"])';
  const list = [...document.querySelectorAll(sel)];
  // Things that only look clickable (a card, a table row in a dropdown), and
  // links without an address: Sweet Shop's "Add to Basket" is one (2026-12-23).
  for (const e of document.querySelectorAll('a:not([href]),div,span,li,td,img,label,p')) {
    if (list.length > 400) break;
    if (list.includes(e)) continue;
    if (getComputedStyle(e).cursor === 'pointer' && (e.tagName === 'A' || (!e.closest('a,button,[role=button]') && !(e.parentElement && getComputedStyle(e.parentElement).cursor === 'pointer')))) list.push(e);
  }
  const out = [];
  for (const e of list) {
    if (out.length >= 140) break;
    if (!shown(e)) continue;
    const tag = e.tagName.toLowerCase(), type = (e.getAttribute('type') || '').toLowerCase();
    const isField = tag === 'textarea' || tag === 'select' || (tag === 'input' && !['submit', 'button', 'reset', 'image', 'checkbox', 'radio'].includes(type)) || e.isContentEditable;
    const lab = e.labels && e.labels.length ? clean([...e.labels].map((l) => {
      const c = l.cloneNode(true); c.querySelectorAll('select,textarea,option').forEach((x) => x.remove()); return c.textContent;
    }).join(' '), 80) : '';
    const by = (e.getAttribute('aria-labelledby') || '').split(/\s+/).map((id) => id && document.getElementById(id)?.textContent).filter(Boolean).join(' ');
    let name = clean(e.getAttribute('aria-label') || by || lab, 80);
    if (!name && !isField) name = clean(e.innerText || e.value || e.getAttribute('title') || e.getAttribute('alt') || e.querySelector('img')?.alt, 80);
    if (!name) name = clean(e.getAttribute('placeholder') || e.getAttribute('title') || e.getAttribute('name') || e.id, 80);
    if (!name && isField) name = clean(e.closest('tr,li,div')?.innerText, 60);
    // The X beside an empty box (Kanban 2026-12-23). Only there: an icon without a
    // name anywhere else could delete something real.
    if (!name && !isField && e.querySelector('svg,img,i')) {
      let row = e.parentElement, boxes = [];
      for (let k = 0; k < 2 && row && !boxes.length; k++, row = boxes.length ? row : row.parentElement) boxes = [...row.querySelectorAll('input:not([type=hidden]),textarea')];
      if (boxes.length === 1 && !boxes[0].value) name = clean(`icon beside the empty box ${boxes[0].placeholder || boxes[0].name || ''}`, 80);
    }
    if (!name && !isField) continue;
    const r = e.getBoundingClientRect();
    const box = e.closest('li,tr,article,[class*=card],[class*=product],[class*=item]');
    const head = box && box !== e ? clean(box.querySelector('h1,h2,h3,h4,h5,h6,[class*=title],[class*=name]')?.textContent, 60) : '';
    const n = out.length + 1;
    e.setAttribute('data-tp-n', String(n));
    out.push({
      n, kind: tag === 'select' ? 'dropdown' : isField ? 'field' : type === 'checkbox' || type === 'radio' ? type : tag === 'a' ? 'link' : 'button',
      name, ...(head && head !== name ? { on: head } : {}),
      ...(isField && tag !== 'select' ? { value: type === 'password' ? (e.value ? '••••' : '') : clean(e.value ?? e.textContent, 60) } : {}),
      ...(tag === 'select' ? { value: clean(e.selectedOptions[0]?.textContent, 40), options: [...e.options].slice(0, 25).map((o) => clean(o.textContent, 40)) } : {}),
      ...(type === 'checkbox' || type === 'radio' ? { checked: e.checked } : {}),
      ...(e.disabled ? { disabled: true } : {}),
      ...(r.bottom < 0 || r.top > innerHeight ? { offscreen: true } : {}),
    });
  }
  return out;
}

export function describeControls(list) {
  return list.map((c) => `${c.n}. ${c.kind} "${c.name}"${c.on ? ` (on: ${c.on})` : ''}${c.value !== undefined ? ` holds "${c.value}"` : ''}${c.options ? ` options: ${c.options.join(' / ')}` : ''}${c.checked !== undefined ? (c.checked ? ' [checked]' : ' [not checked]') : ''}${c.disabled ? ' [disabled]' : ''}${c.offscreen ? ' [further down or up]' : ''}`).join('\n');
}

// Ticks that changed since the last look. Not text, so the tester heard "nothing new"
// after every "Check All" and clicked it 17 times (2026-12-25).
export function newTicks(before, now) {
  const key = (c) => `${c.on || ''}|${c.name}`, had = new Map((before || []).filter((c) => c.checked !== undefined).map((c) => [key(c), c.checked]));
  return (now || []).filter((c) => c.checked !== undefined && had.has(key(c)) && had.get(key(c)) !== c.checked)
    .slice(0, 12).map((c) => `"${c.name}" is now ${c.checked ? '[checked]' : '[not checked]'}`).join(', ');
}

// Runs in the page: its words in reading order, WITH what stands in the boxes. A
// person sees "2 persons" where the page has a box holding 2 and the word
// "persons"; two right answers were thrown away over that (Hotel 2026-12-23).
export function wordsInPage() {
  const out = [], skip = new Set(['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE', 'OPTION', 'TEXTAREA', 'TITLE']);
  const shown = (e) => { const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0 && getComputedStyle(e).visibility !== 'hidden'; };
  const w = document.createTreeWalker(document.body, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT);
  for (let k = 0; k < 20000 && w.nextNode(); k++) {
    const n = w.currentNode;
    if (n.nodeType === 3) { if (n.nodeValue.trim() && !skip.has(n.parentElement.tagName) && shown(n.parentElement)) out.push(n.nodeValue); continue; }
    if (n.tagName === 'SELECT') { if (shown(n)) out.push(n.selectedOptions[0]?.textContent || ''); } else if ((n.tagName === 'TEXTAREA' || (n.tagName === 'INPUT' && !['hidden', 'password', 'checkbox', 'radio', 'file'].includes(n.type))) && shown(n)) out.push(n.value);
  }
  return out.join(' ').replace(/\s+/g, ' ').trim();
}

// Lines on the page now that were not there before.
export function newLines(before, now, max = 700) {
  const had = new Set(String(before || '').split('\n').map((l) => l.replace(/\s+/g, ' ').trim()));
  return String(now || '').split('\n').map((l) => l.replace(/\s+/g, ' ').trim()).filter((l) => l && !had.has(l)).join(' | ').slice(0, max);
}

// The same lines in another order: a sorted list has no new text at all, and the
// tester scrolled 45 times looking for the difference (ATID Store 2026-12-23).
export function newOrder(before, now, max = 1500) {
  const lines = (t) => String(t || '').split('\n').map((l) => l.replace(/\s+/g, ' ').trim()).filter(Boolean);
  const a = lines(before), b = lines(now);
  const inB = new Set(b), inA = new Set(a);
  const x = a.filter((l) => inB.has(l)), y = b.filter((l) => inA.has(l));
  // Mostly the same page, or it is simply another page.
  if (y.length < 6 || y.length < b.length * 0.7) return '';
  const at = y.findIndex((l, i) => l !== x[i]);
  if (at < 0 || x.length !== y.length) return '';
  return b.slice(b.indexOf(y[at])).join(' | ').slice(0, max);
}

// ── working the page ─────────────────────────────────────────
const pageWords = async (page) => [await page.evaluate(wordsInPage).catch(() => ''), await inFrames(page, wordsInPage)].filter(Boolean).join('\n');
const pageText = async (page) => [await page.evaluate(() => document.body?.innerText || '').catch(() => ''), await framesText(page)].filter(Boolean).join('\n');

// Clicking a box writes nothing. Three tries clicked "Guests" 13 times each,
// waiting for something to happen (Hotel 2026-12-23).
const inBox = (n) => ` The cursor is in that box now. To write in it, use {"do":"type",${n ? `"n":${n},` : ''}"text":"..."}; it replaces what is there.`;

// One action on a numbered control. Returns { ok, said }.
export async function act(page, a, controls, style, { refuse, startUrl, mayDelete }) {
  const c = controls.find((x) => x.n === Number(a.n));
  const loc = c ? page.locator(`[data-tp-n="${c.n}"]`).first() : null;
  const need = () => ({ ok: false, said: `There is no control number ${a.n} on this page.` });
  if (a.do === 'double_click' && !c && a.x !== undefined) a = { ...a, do: 'click_at', double: true };
  const no = c && (a.do === 'click' || a.do === 'double_click') ? await refuse?.(c.name, page) : '';
  if (no) return { ok: false, refused: true, said: no };
  try {
    switch (a.do) {
      case 'click': {
        if (!loc) return need();
        if (style.keyboard && ['button', 'link'].includes(c.kind)) {
          await loc.focus({ timeout: 4000 });
          const has = await loc.evaluate((e) => document.activeElement === e).catch(() => false);
          if (has) { await page.keyboard.press('Enter'); return { ok: true, name: c.name, said: `Pressed Enter on "${c.name}".` }; }
        }
        // A real click: it fails, and says so, when something covers the control.
        await loc.click({ timeout: 6000 });
        return { ok: true, name: c.name, said: `Clicked "${c.name}".${c.kind === 'field' ? inBox(c.n) : ''}` };
      }
      case 'double_click': {
        if (!loc) return need();
        await loc.dblclick({ timeout: 6000 });
        return { ok: true, name: c.name, said: `Double-clicked "${c.name}".` };
      }
      // By its position on the screenshot: for what is seen but not in the list.
      case 'click_at': {
        const u = await lookAt(page, a.x, a.y);
        if (!u) return { ok: false, said: NOTHING_THERE };
        const what = clip(a.what, 80), name = u.name || what;
        const stop = await refuse?.(name, page) || (!mayDelete && removesBySight(u, what) ? 'That looks like it removes something. Leave it alone.' : '');
        if (stop) return { ok: false, refused: true, said: stop };
        const k = await clickAt(page, u, { mayDelete, double: !!a.double });
        if (k.deleting) return { ok: false, refused: true, said: 'That button tried to delete something, so it was stopped before anything was lost. Leave it alone.' };
        if (!k.ok) return { ok: false, said: `That did not go through (${k.why}).` };
        return { ok: true, name, said: `${a.double ? 'Double-clicked' : 'Clicked'} at ${u.x},${u.y}: ${u.name ? `"${u.name}"` : what ? `${what} (it has no name)` : 'something without a name'}${u.disabled ? ', which is switched off' : u.control ? '' : '. It does not look like a button or a box'}.${u.field ? inBox() : ''}` };
      }
      case 'type': {
        if (a.n === undefined || a.n === null || a.n === '') return await typeHere(page, a.text);
        if (!loc) return need();
        const text = String(a.text ?? '');
        const type = await loc.evaluate((e) => (e.tagName === 'INPUT' ? e.type : e.tagName).toLowerCase());
        if (['date', 'time', 'datetime-local', 'month', 'week', 'color', 'range'].includes(type)) await loc.fill(text, { timeout: 5000 });
        else {
          await loc.click({ timeout: 5000 });
          await loc.fill('', { timeout: 4000 }).catch(() => {});
          await loc.pressSequentially(text, { delay: style.slow ? 90 : 25, timeout: 15000 });
        }
        const holds = await loc.evaluate((e) => ('value' in e ? e.value : e.textContent)).catch(() => null);
        return { ok: true, name: c.name, said: `Typed into "${c.name}". The box now holds "${clip(holds, 80)}".` };
      }
      case 'select': {
        if (!loc) return need();
        if (c.kind !== 'dropdown') return { ok: false, said: `"${c.name}" is not a simple dropdown. Click it, then click the option.` };
        const want = norm(a.text);
        const opts = await loc.evaluate((e) => [...e.options].map((o) => o.textContent.replace(/\s+/g, ' ').trim()));
        const pick = opts.findIndex((o) => norm(o) === want) >= 0 ? opts.findIndex((o) => norm(o) === want) : opts.findIndex((o) => want && norm(o).includes(want));
        if (pick < 0) return { ok: false, said: `"${clip(a.text, 60)}" is not in this dropdown. It has: ${opts.slice(0, 25).join(' / ')}` };
        await loc.selectOption({ index: pick }, { timeout: 5000 });
        return { ok: true, name: c.name, said: `Chose "${opts[pick]}" in "${c.name}".` };
      }
      case 'key': {
        const k = ['Enter', 'Escape', 'Tab', 'ArrowDown', 'ArrowUp'].includes(a.text) ? a.text : null;
        if (!k) return { ok: false, said: 'Only Enter, Escape, Tab, ArrowDown and ArrowUp can be pressed.' };
        if (k === 'Enter') {
          // Enter sends a form: the same rules as clicking its button.
          const btn = await page.evaluate(() => {
            const f = document.activeElement?.closest?.('form');
            const b = f?.querySelector('button[type=submit],input[type=submit],button:not([type])');
            return (document.activeElement?.innerText || '') + ' ' + (b ? b.innerText || b.value || '' : '');
          }).catch(() => '');
          const stop = await refuse?.(btn.trim(), page);
          if (stop) return { ok: false, refused: true, said: stop };
        }
        await page.keyboard.press(k);
        return { ok: true, said: `Pressed ${k}.` };
      }
      case 'goto': {
        const u = new URL(String(a.text || ''), page.url());
        if (u.host !== new URL(startUrl).host) return { ok: false, said: 'That address is outside the app.' };
        await page.goto(u.href, { waitUntil: 'domcontentloaded', timeout: 20000 });
        return { ok: true, said: `Opened ${u.pathname}.` };
      }
      case 'read': return await readAround(page, a.text);
      case 'scroll': {
        const up = a.text === 'up';
        // A list or table with its own scrollbar: only what is under the mouse moves.
        if (a.x !== undefined && a.y !== undefined) {
          const u = await lookAt(page, a.x, a.y);
          if (!u) return { ok: false, said: NOTHING_THERE };
          await page.mouse.move(u.x, u.y); await page.mouse.wheel(0, up ? -200 : 200); await page.waitForTimeout(400);
          return { ok: true, said: `Scrolled ${up ? 'up' : 'down'} at ${u.x},${u.y}.` };
        }
        const where = () => page.evaluate(() => [Math.round(scrollY), Math.round(document.documentElement.scrollHeight - innerHeight)]).catch(() => null);
        const was = await where();
        await page.mouse.wheel(0, up ? -650 : 650);
        await page.waitForTimeout(400);
        const is = await where();
        // Only when the whole page scrolls: a list inside it may still have moved.
        if (is && was && is[1] > 0 && is[0] === was[0]) return { ok: true, said: `The page did not scroll: it is already at the ${up ? 'top' : 'bottom'}.` };
        return { ok: true, said: is && is[1] > 0 && is[0] >= is[1] - 2 ? 'Scrolled to the bottom of the page.' : 'Scrolled.' };
      }
      case 'wait': await page.waitForTimeout(2500); return { ok: true, said: 'Waited.' };
      default: return { ok: false, said: `"${clip(a.do, 20)}" is not an action.` };
    }
  } catch (e) {
    const m = String(e.message || '');
    const over = m.match(/<([^>]{1,80})>[^\n]*intercepts pointer events/);
    if (over) return { ok: false, said: `"${c?.name}" could not be clicked: something is on top of it. Close what covers it first (an open list, a banner, a popup), for example by clicking an empty spot or pressing Escape.` };
    return { ok: false, said: `That did not go through (${clip(m.split('\n')[0], 120)}).` };
  }
}

export function tryPrompt({ scenario, claim, secondLook, style, earlier, stopBeforePay }) {
  return `You are a careful tester using a website in a real browser. Do what the customer asked, from the start page, and find out if the app does it.

WHAT THE CUSTOMER ASKED:
"${userGoal(scenario)}"
${todayLine()}
${claim ? `\nAN EARLIER TESTER SAID (this may be wrong, tools often make mistakes):\n"${clip(claim, 600)}"\nFind out for yourself whether the app really does that.\n` : ''}${secondLook ? `
AN EARLIER TESTER SAYS IT WORKS. Earlier testers sometimes stop looking too soon: they read the first lines of a list and not the rest, believe how a button looks without pressing it, or do not add up a total. Do everything the customer asked yourself, and check each thing they expect as strictly as you can. Look only at what the customer asked, not for other faults. If it holds, say WORKS: most of the time it does.
` : ''}${claim || secondLook ? `
The earlier tester did the same in this app before you. What it made can still be there (a name with TP-TEST, a record, a cart that belongs to the account). That is not a fault: judge what YOU do now, and count from what was there when you started. If a thing can be done only once and it is already done (a quote accepted, a job closed), open it and judge how it stands now.
` : ''}
THIS TRY: ${style.tip}
${earlier ? `\nNOTES FROM EARLIER TRIES (how the page works, not a verdict):\n${earlier}\n` : ''}
Each turn you get what your last action did, the text that is new on the page, a numbered list of the controls, and a screenshot. Answer with ONLY one JSON object:
{"do":"click","n":<number>}
{"do":"click_at","x":<pixels>,"y":<pixels>,"what":"<what you see there>"}   for anything you see on the screenshot that is not in the list
{"do":"double_click","n":<number>}   or "x" and "y" instead of "n"; when the customer asks for a double click or the page says so
{"do":"type","n":<number>,"text":"..."}   replaces what the box holds; no click needed first. Without "n" it types where the cursor is, after you clicked a box by position
{"do":"select","n":<number>,"text":"<option>"}   only for a dropdown in the list
{"do":"key","text":"Enter|Escape|Tab|ArrowDown|ArrowUp"}
{"do":"goto","text":"<address inside the app>"}
{"do":"scroll","text":"down|up"}   the whole page; with "x" and "y" the list or table at that position, when it has its own scrollbar
{"do":"read","text":"<words you see near it>"}   gives you the text of the page around those words, also rows that are scrolled out of sight; use it for tables, long lists and sums
{"do":"wait"}
{"do":"finish","verdict":"WORKS|BROKEN|UNSURE","quote":"<exact words copied from the page that prove it>","why":"<one or two short plain sentences>","differs":"<what you had to do differently from the request, in one plain sentence; empty if nothing>"}

Finish with:
- WORKS: you did everything the customer asked and the page shows the expected result.
- BROKEN: you did it correctly, your actions went through, and the app then showed something wrong: another item, a wrong number, an error, or nothing at all.
- UNSURE: you could not get there, or you cannot tell.
- Judge every step the customer named, not only the last one. SO FAR tells you what the page showed after each of your actions; a message that is gone by now still counts.
- "quote" must be copied exactly from the page as it is now, and must show the thing in question. For two or more pieces, put " | " between them.
${stopBeforePay ? '- Stop at the last screen before paying or booking. Reaching it with the right content is WORKS. If the customer speaks of what comes after it (a confirmation page), check the same facts on this last screen, and say in "differs" that the confirmation itself was not opened.\n' : ''}- "why" is read by the app's owner, who is not technical: say what the customer does and what happens. No control numbers, no code, nothing about this test tool.
- Refuse optional cookies when asked.

${HOW_TO_WORK}

${HOW_TO_JUDGE}

You have ${MAX_TURNS} turns.`;
}

// One try in its own fresh window. ask(content) → Claude's text.
export async function oneTry({ browser, storageState, startUrl, scenario, claim, secondLook, style, earlier, stopBeforePay, refuse, ask, siteDown, shot, overBudget, mayDelete }) {
  const context = await browser.newContext({ viewport: style.viewport || { width: 1280, height: 800 }, ...(storageState ? { storageState } : {}) });
  const log = [];
  const moments = [];       // what the page newly showed after each action
  let confronted = null;
  let page, seen = '', lastText = '', lastControls = null, lastActionFailed = false, picture = null;
  const keep = async () => { try { return (await shot?.(picture)) || null; } catch { return null; } };
  try {
    page = await context.newPage();
    page.setDefaultTimeout(8000);
    page.on('dialog', (d) => d.dismiss().catch(() => {}));
    const trouble = [];
    page.on('pageerror', (e) => trouble.push('the page hit an error: ' + clip(e.message, 120)));
    page.on('response', (r) => { try { if (r.status() >= 500 && new URL(r.url()).host === new URL(startUrl).host) trouble.push(`the app's server answered with error ${r.status()}`); } catch {} });
    await page.goto(startUrl, { waitUntil: 'domcontentloaded', timeout: 30000 });
    const settle = async () => {
      await page.waitForTimeout(style.slow ? 2200 : 900);
      await page.waitForLoadState('networkidle', { timeout: 4000 }).catch(() => {});
    };
    await settle();
    const history = [];
    let said = 'The start page is open.', refusals = 0, sentBack = 0, lastDone = '', sameDone = 0, dead = new Map();
    const looks = async () => `${await pageText(page)}\n${await pageWords(page)}\n${await page.evaluate(ticksInPage).catch(() => '')}\n${page.url()}`;
    for (let turn = 0; turn < MAX_TURNS; turn++) {
      if (overBudget?.()) return { verdict: 'UNSURE', why: '', note: 'cost limit', log, stopped: true };
      // A link that opened a new tab: go on there.
      const tabs = context.pages(); if (tabs[tabs.length - 1] !== page && !tabs[tabs.length - 1].isClosed()) { page = tabs[tabs.length - 1]; await settle(); }
      const text = await pageText(page);
      const controls = await page.evaluate(listControls).catch(() => []);
      const ticks = newTicks(lastControls, controls); lastControls = controls;
      const fresh = [newLines(lastText, text), ticks].filter(Boolean).join(' | '), order = lastText ? newOrder(lastText, text) : '';
      // Its memory holds what the page answered, not only what it clicked.
      if (history.length && fresh && lastText && moments.length < history.length) {
        const after = history[history.length - 1];
        moments.push({ after, text: fresh });
        history[history.length - 1] = `${after} The page then showed: "${clip(fresh, 160)}"`;
      }
      lastText = text; seen += '\n' + text + '\n' + ticks + '\n' + await pageWords(page);
      const img = await page.screenshot({ type: 'jpeg', quality: 60, timeout: 10000 }).catch(() => null);
      if (img) picture = img;
      const problems = trouble.splice(0).slice(0, 3);
      const body = `${history.length ? 'SO FAR:\n' + history.map((h, i) => `${i + 1}. ${h}`).join('\n') + '\n\n' : ''}LAST ACTION: ${said}${problems.length ? `\nALSO: ${[...new Set(problems)].join('; ')}` : ''}\nPAGE: ${page.url()}\nNEW TEXT: ${fresh || '(nothing new)'}${order ? `\nTHE LIST IS NOW IN THIS ORDER: ${order}` : ''}\n\nCONTROLS:\n${describeControls(controls) || '(none)'}\n\nTurn ${turn + 1} of ${MAX_TURNS}. Your next JSON:`;
      const content = [...(img ? [{ type: 'image', source: { type: 'base64', media_type: 'image/jpeg', data: img.toString('base64') } }] : []), { type: 'text', text: body }];
      const a = parseJsonAnswer(await ask(tryPrompt({ scenario, claim, secondLook, style, earlier, stopBeforePay }), content));
      if (!a || !a.do) { said = 'That was not one JSON object. Answer with one JSON object only.'; continue; }
      if (a.do === 'finish') {
        const now = await pageText(page);
        // What the tester was shown: the text, the boxes, and the list of controls.
        const shownNow = [now, await pageWords(page), describeControls(controls)].join('\n');
        // What the page said at the disputed moment is proof too, although it is gone by
        // now: "2: Too high!" was quoted rightly three times and not accepted (2026-12-25).
        const past = confronted || (claim ? momentOf(claim, moments) : null);
        const out = settleTry(a, { textNow: shownNow + (past ? '\n' + past.text : ''), textSeen: seen + '\n' + shownNow, lastActionFailed });
        // "It works", but in this very try the page said what the earlier tester
        // calls wrong: it has to look at that moment first.
        const m = out.verdict === 'WORKS' ? past : null;
        if (m && !confronted && turn < MAX_TURNS - 1) {
          confronted = m;
          said = `Before you say it works: after "${clip(m.after, 90)}" the page showed "${clip(m.text, 200)}". The earlier tester says that is wrong. Judge that moment against what the customer asked. If it is wrong, finish with BROKEN and quote those words. If it is right, finish with WORKS and say in "why" why those words are right.`;
          continue;
        }
        if (m) out.contested = true;
        // A quote in its own words is not proof. It may correct it, then it counts or not.
        if (out.note === 'the proof was not on the page' && sentBack < 2 && turn < MAX_TURNS - 1) {
          sentBack++;
          const miss = quoteMisses(a.quote, a.verdict === 'WORKS' ? seen + '\n' + shownNow : shownNow + (past ? '\n' + past.text : '')).slice(0, 4).map((m) => `"${clip(m, 60)}"`).join(', ');
          said = `Your answer was not accepted yet: ${miss || 'your quote'} is not on the page in these words. Look again and finish with words copied exactly from the page, " | " between pieces. If the page does not show it, the answer is UNSURE.`;
          continue;
        }
        return { ...out, log, url: page.url(), screenshot: await keep() };
      }
      const was = await looks();
      const r = await act(page, a, controls, style, { refuse, startUrl, mayDelete });
      lastActionFailed = !r.ok && !r.refused;
      await settle();
      said = r.said;
      history.push(clip(r.said, 160)); log.push(clip(r.said, 160));
      // The same click again and again without a change: say so, plainly.
      const done = a.do.startsWith('click') && r.ok ? norm(r.name) : '';
      sameDone = done && done === lastDone && await pageText(page) === text ? sameDone + 1 : 0;
      lastDone = done;
      if (sameDone >= 1) said += ` That is the same thing ${sameDone + 1} times in a row and nothing on the page changed. Do something else.`;
      // A dead button. 2026-12-25, a bookshop: "Add to cart" did nothing, five tries
      // pressed it 13 times and more, ran out of turns, and the report said "unsure".
      if (a.do.startsWith('click') && r.ok && r.name && !/cursor is in that box|does not look like a button/i.test(r.said)) {
        const same = await looks() === was, k = norm(r.name);
        if (!same) dead = new Map();
        else {
          dead.set(k, (dead.get(k) || 0) + 1);
          if (dead.get(k) >= 3) said += ` You have pressed "${clip(r.name, 60)}" ${dead.get(k)} times in this try and no text, box or tick on the page changed. If you can see a change on the screenshot, go on. Otherwise do not press it again. Look at the place where its result should be (open the cart, the list, the record). Then decide: if the result is not there and nothing on the page explains it (an empty box, a message, a choice you still have to make, a download, a copied text), a customer gets nothing here either: finish with BROKEN and quote the words that show it did not happen. If something does explain it, do that first.`;
        }
      }
      // Asking for the same forbidden button again and again gets nowhere.
      refusals = r.refused ? refusals + 1 : 0;
      if (refusals === 2) said += ' Do not press it again. Your next answer must be "finish": judge what you did and what the page shows up to here.';
      if (refusals >= 3) return { verdict: 'UNSURE', why: '', note: 'stopped at a button it may not press', log, url: page.url(), screenshot: await keep() };
      if (!r.ok && siteDown && /ERR_|Timeout/i.test(r.said)) { const d = await siteDown(); if (d) return { verdict: 'DOWN', why: d.reason, log }; }
    }
    return { verdict: 'UNSURE', why: '', note: 'ran out of turns', log, url: page.url(), screenshot: await keep() };
  } catch (e) {
    return { verdict: 'UNSURE', why: '', note: clip(e.message, 160), log, screenshot: await keep() };
  } finally { await context.close().catch(() => {}); }
}

// Up to 5 tries. Returns { outcome:'BUG'|'WORKS'|'UNSURE'|'DOWN', tries, intermittent, best }.
export async function investigate(opts) {
  const { max = MAX_TRIES, onTry, siteDown, proof = false, secondLook = false } = opts;
  const tries = [];
  let outcome = null;
  while (!(outcome = decide(tries, max, proof))) {
    const style = STYLES[tries.length % STYLES.length];
    // A second look that finds neither proof nor a fault stops sooner.
    if (secondLook && tries.length >= MAX_SECOND_LOOKS && tries.every((t) => t.verdict === 'UNSURE')) { outcome = 'UNSURE'; break; }
    onTry?.(tries.length + 1, max);
    // Later tries learn how the page works, never what an earlier try concluded.
    const earlier = tries.slice(-2).map((t) => t.log.slice(-8).map((l) => '- ' + l).join('\n')).filter(Boolean).join('\n');
    const t = { ...(await (opts.runTry || oneTry)({ ...opts, style, earlier })), style: style.name };
    if (t.verdict !== 'WORKS' && siteDown && t.verdict !== 'DOWN') { const d = await siteDown(); if (d) { t.verdict = 'DOWN'; t.why = d.reason; } }
    tries.push(t);
    if (t.stopped) { outcome = decide(tries, tries.length, proof); break; }
  }
  const want = { BUG: 'BROKEN', WORKS: 'WORKS', DOWN: 'DOWN' }[outcome];
  const best = tries.filter((t) => t.verdict === want).pop() || tries.filter((t) => t.why).pop() || tries[tries.length - 1];
  return { outcome, tries, best, intermittent: tries.some((t) => t.verdict === 'WORKS') && tries.some((t) => t.verdict === 'BROKEN') };
}

// ── the final word on a run ──────────────────────────────────
// Decides whether a run needs the second tester, runs it, and writes the outcome
// into the result. investigate(claim, onTry) → as above.
export async function settleRun({ result, investigate: look, say, checkWorks = true }) {
  const proven = (result.bugs || []).filter((b) => b.proven);
  const claims = (result.bugs || []).filter((b) => !b.proven);
  const s = result.summary || (result.summary = {});
  if (/needs a login and none was given/i.test(result.agentSummary || '')) return { changed: false };
  const clear = result.status === 'completed' || (result.status === 'completed_with_unverified' && result.goalCheck?.met === 'yes');
  if (!claims.length && proven.length) {
    // A sum that is wrong stays wrong, whatever the written analysis made of it.
    result.analysis = `- Result: fail\n- What worked: see the steps\n- Root-cause bugs: \n${proven.map((b, i) => `${i + 1}. ${b.description}`).join('\n')}`;
    return { changed: false };
  }
  const secondLook = !claims.length && clear;
  if (secondLook && !checkWorks) return { changed: false };
  const firstDiffers = result.goalCheck?.differs;

  const runs = [];
  let failed = null;
  try {
    if (claims.length) {
      for (const bug of claims.slice(0, 3)) {
        // Already confirmed in other words: not checked, paid and listed twice.
        if (runs.some((x) => x.r.outcome === 'BUG' && sameProblem(bug.description, x.bug.description, x.r.best))) continue;
        runs.push({ bug, r: await look(bug.description, (n, max) => say?.(`Checking that problem again from a fresh page (try ${n} of up to ${max})…`), { proof: claimHasProof(bug.description, result.steps) }) });
      }
    } else if (secondLook) {
      runs.push({ bug: null, r: await look('', (n) => say?.(n === 1 ? 'It looks like it works. A second tester now checks that from a fresh page…' : `The second tester looks once more from a fresh page (try ${n})…`), { secondLook: true }) });
    } else {
      const doubt = s.goalNotMet || s.goalUnproven || (s.stuckAt ? `"${s.stuckAt}" does nothing when clicked` : '');
      runs.push({ bug: null, r: await look(doubt, (n, max) => say?.(`I am not sure yet, so I am trying it again from a fresh page (try ${n} of up to ${max})…`)) });
    }
  } catch (e) { failed = clip(e.message, 200) || 'failed'; }

  // Nothing the first tester said counts as proven until it was seen again.
  for (const b of claims) b.confidence = Confidence.LOW;
  result.recheck = {
    ...(secondLook ? { secondLook: true } : {}),
    ...(failed ? { error: failed } : {}),
    runs: runs.map(({ bug, r }) => ({ claim: bug ? clip(bug.description, 300) : null, outcome: r.outcome, intermittent: r.intermittent, tries: r.tries })),
  };
  const down = runs.find((x) => x.r.outcome === 'DOWN');
  if (down) return { changed: true, down: down.r.best?.why || 'it does not answer' };

  const found = runs.filter((x) => x.r.outcome === 'BUG');
  const unsure = runs.find((x) => x.r.outcome === 'UNSURE');
  const works = runs.find((x) => x.r.outcome === 'WORKS');
  const confirmed = found.map(({ bug, r }) => {
    const { check, step, expected, ...rest } = bug || {};
    return classifyFailure({
      ...rest, cause: bug?.cause || 'recheck_confirmed', category: Category.APP_BUG, confidence: Confidence.HIGH, severity: bug?.severity || 'medium',
      description: `${r.best.why}${r.intermittent ? ' It does not happen every time.' : ''}`,
      actual: r.best.quote ? `The page shows: ${r.best.quote}` : bug?.actual,
      url: r.best.url, screenshot: r.best.screenshot || bug?.screenshot, tries: r.tries.length,
    });
  }).filter((b, i, a) => a.findIndex((x) => norm(x.description) === norm(b.description)) === i);
  result.findings = [...(result.findings || []), ...confirmed];
  result.bugs = [...proven, ...confirmed];
  Object.assign(s, { bugs: result.bugs.length, stuckAt: undefined, goalNotMet: undefined, goalUnproven: undefined });

  if (result.bugs.length) {
    result.status = 'completed_with_bugs';
    Object.assign(s, { completed: true, blocked: false });
    result.goalCheck = undefined;
  } else if (works && !unsure && !failed) {
    result.status = 'completed';
    Object.assign(s, { completed: true, blocked: false });
    result.goalCheck = { met: 'yes', proof: works.r.best.why, missing: '', ...(works.r.best.differs || firstDiffers ? { differs: works.r.best.differs || firstDiffers } : {}) };
    if (works.r.best.log.some((l) => /this is the payment step/i.test(l))) result.reachedPaymentStep = true;
  } else {
    const u = unsure?.r;
    const last = u?.best || {};
    result.status = 'incomplete';
    Object.assign(s, { completed: false, unsure: {
      tries: u ? u.tries.length : 0, max: MAX_TRIES,
      ...(u?.tries.some((t) => t.stopped) ? { stoppedByCost: true } : {}),
      ...(secondLook ? { firstSaidWorks: true } : {}),
      what: last.why || clip(claims[0]?.description, 300) || (secondLook ? 'The first tester says it works, but a second tester could not confirm it.' : ''), did: (last.log || []).slice(-12),
      screenshot: last.screenshot || claims[0]?.screenshot || null, url: last.url || '',
    } });
    result.goalCheck = undefined;
  }
  const told = { BUG: 'the problem is real', WORKS: 'it works', UNSURE: 'still unsure' };
  result.analysis = [
    `- Result: ${result.bugs.length ? 'fail' : s.unsure ? 'partial' : 'pass'}`,
    `- What worked: ${works ? works.r.best.why : 'see the steps'}`,
    `- Root-cause bugs: ${result.bugs.length ? '\n' + result.bugs.map((b, i) => `${i + 1}. ${b.description}`).join('\n') : 'None'}`,
    `- Checked again: ${runs.map((x) => `${x.r.tries.length} ${x.r.tries.length === 1 ? 'try' : 'tries'}, ${told[x.r.outcome]}`).join('; ') || 'could not run'}`,
    ...(secondLook && !works ? [`- Note: the first tester said it works; the second tester ${result.bugs.length ? 'found the problem above' : 'could not confirm it'}.`] : []),
    ...(s.unsure ? ['- Recommendation: Unsure. Please test this manually.'] : []),
  ].join('\n');
  return { changed: true };
}
