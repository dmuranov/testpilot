// What a visitor could see change after a click, for the click-everything check.
// Asked only right before a button would be called dead. Three false "does
// nothing" on 2026-12-23: a cart counter going from 0 to 1 (same length of text),
// a preselected option, and a panel that slides in without new text.

// Runs in the page.
export function lookInPage() {
  const names = (e) => (typeof e?.className === 'string' ? e.className : '');
  let near = 0;
  // Everything on screen, not only buttons: a sidebar can be plain blocks.
  for (const e of [...document.querySelectorAll('body *')].slice(0, 5000)) {
    const r = e.getBoundingClientRect();
    if (r.width > 1 && r.height > 1 && r.right > 0 && r.left < innerWidth && r.bottom > 0 && r.top < innerHeight && getComputedStyle(e).visibility !== 'hidden') near++;
  }
  return JSON.stringify([location.href, document.body?.innerText || '', near, names(document.documentElement), names(document.body)]);
}

// Runs in the page, on the control: is it an option that is chosen already?
export function chosenInPage(e) {
  const r = e.matches('input') ? e : (e.control || e.querySelector('input[type=radio]') || e);
  return (r.type === 'radio' && r.checked) || (r.getAttribute('role') === 'radio' && r.getAttribute('aria-checked') === 'true') || r.getAttribute('aria-selected') === 'true';
}

// TestPilot presses Escape itself to close what is in its way. An error the page
// throws at that key is not the fault of the button being checked (ATID Store:
// one such error was blamed on 9 buttons). Returns whether an error now is ours.
export function watchEscape(page, ms = 600) {
  let at = 0;
  const press = page.keyboard.press.bind(page.keyboard);
  page.keyboard.press = async (key, o) => {
    if (key !== 'Escape') return press(key, o);
    at = Infinity;
    try { return await press(key, o); } finally { at = Date.now(); }
  };
  return () => at === Infinity || Date.now() - at < ms;
}

// Runs in the page, on the control: did an earlier click put it out of reach, by
// something lying on top of it or by hiding it? Kanban's
// "Add New Task" window is a plain grey sheet that Escape does not close; 57 of 84
// controls under it "could not be reached" (2026-12-23).
export function coveredInPage(e) {
  e.scrollIntoView({ block: 'center', inline: 'nearest', behavior: 'instant' });
  const r = e.getBoundingClientRect(), x = r.left + r.width / 2, y = r.top + r.height / 2;
  // It was on the page when the list was made: a menu closed or a panel slid away.
  if (r.width < 1 || r.height < 1 || x < 0 || y < 0 || x >= innerWidth || y >= innerHeight) return true;
  const top = e.getRootNode().elementFromPoint?.(x, y);
  return !!top && !e.contains(top) && !top.contains(e) && top.closest('label')?.control !== e;
}

// The page as a visitor finds it. An address that differs only after # does not
// load again by itself.
export async function openFresh(page, url) {
  await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 30000 }).catch(() => {});
  if (url.includes('#')) await page.reload({ waitUntil: 'domcontentloaded', timeout: 20000 }).catch(() => {});
  await page.waitForTimeout(1200);
}

// Runs in the page: a spot on an empty sheet that lies over the whole page, the
// place where a person clicks to close a window. Never above something clickable:
// Kanban's sheet let the click through to "Hide Sidebar" under it.
export function sheetSpotInPage() {
  const X = [innerWidth - 8, 8, innerWidth * 0.85, innerWidth * 0.15], Y = [innerHeight - 8, 8, innerHeight * 0.75, innerHeight * 0.5, innerHeight * 0.25];
  for (const [x, y] of Y.flatMap((y) => X.map((x) => [Math.round(x), Math.round(y)]))) {
    const e = document.elementFromPoint(x, y); if (!e || e === document.body || e === document.documentElement) continue;
    const r = e.getBoundingClientRect(), own = [...e.childNodes].some((n) => n.nodeType === 3 && n.nodeValue.trim());
    if (['fixed', 'absolute'].includes(getComputedStyle(e).position) && r.width * r.height > innerWidth * innerHeight * 0.7 && !own && !e.closest('a,button,[role=button]')
      && !document.elementsFromPoint(x, y).some((u) => u !== e && (getComputedStyle(u).cursor === 'pointer' || u.matches('a,button,input,select,textarea,[role=button]')))) return { x, y };
  }
  return null;
}

// Before a click: whatever an earlier click left on top is cleared away, the way a
// person does it: Escape, a click beside the window, and only then a new page load.
// → '' (nothing was in the way) | 'closed' | 'reloaded'
export async function uncover(page, url, item) {
  if (!item.selector) return '';
  const covered = () => page.locator(item.selector).first().evaluate(coveredInPage, null, { timeout: 1500 }).catch(() => false);
  if (!await covered()) return '';
  await page.keyboard.press('Escape').catch(() => {});
  await page.waitForTimeout(400);
  if (page.url() === url && !await covered()) return 'closed';
  const spot = await page.evaluate(sheetSpotInPage).catch(() => null);
  if (spot) {
    await page.mouse.click(spot.x, spot.y).catch(() => {});
    await page.waitForTimeout(500);
    if (page.url() === url && !await covered()) return 'closed';
  }
  await openFresh(page, url);
  return 'reloaded';
}

// Is the control from the list still there? Some apps show other content on every
// load (Kanban makes up new boards and cards each time).
// → 'same' | 'elsewhere' (find it by its name) | 'gone' | { now: 'the name of what stands there now' }
export async function stillThere(page, item) {
  if (!item.selector || !item.named) return 'same';
  const norm = (t) => String(t || '').replace(/\s+/g, ' ').trim(), low = (t) => norm(t).toLowerCase();
  const seen = await page.locator(item.selector).first().innerText({ timeout: 1500 }).catch(() => null);
  const a = low(seen), b = low(item.label);
  if (seen !== null && (a === b || a.startsWith(b) || b.startsWith(a))) return 'same';
  if (await page.getByText(item.label, { exact: true }).count().catch(() => 1) || await page.getByRole(item.kind === 'link' ? 'link' : 'button', { name: item.label }).count().catch(() => 1)) return 'elsewhere';
  return norm(seen) ? { now: norm(seen).slice(0, 60) } : 'gone';
}

// The last word before "does nothing": the same click on a freshly opened page.
// A window opened by an earlier click may still cover everything (Kanban
// 2026-12-23: 20 working buttons reported dead). → 'works' | 'dead' | 'blocked'
export async function tryFresh(page, url, item) {
  try {
    await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 20000 });
    await page.reload({ waitUntil: 'domcontentloaded', timeout: 20000 });   // an address that differs only after # does not load again by itself
    await page.waitForTimeout(1500);
    const same = (t) => String(t || '').replace(/\s+/g, ' ').trim().toLowerCase();
    let el = item.selector ? page.locator(item.selector).first() : null;
    if (el && item.named) {
      const now = same(await el.innerText({ timeout: 1500 }).catch(() => ''));
      if (now && !now.startsWith(same(item.label)) && !same(item.label).startsWith(now)) el = null;
    }
    if (!el && item.named) el = page.getByText(item.label, { exact: true }).first();
    if (!el) return 'blocked';
    const a = await page.evaluate(lookInPage);
    await page.waitForTimeout(1000);
    const still = await page.evaluate(lookInPage) === a;
    const tabs = page.context().pages().length;
    let opened = false;
    const onTab = () => { opened = true; };
    page.context().once('page', onTab);
    const ok = await el.click({ timeout: 4000 }).then(() => true).catch(() => false);
    await page.waitForTimeout(1200);
    page.context().off('page', onTab);
    if (!ok) return 'blocked';
    if (opened || page.context().pages().length > tabs) return 'works';
    const c = await page.evaluate(lookInPage).catch(() => null);
    return still && c !== null && c !== a ? 'works' : 'dead';
  } catch { return 'blocked'; }
}
