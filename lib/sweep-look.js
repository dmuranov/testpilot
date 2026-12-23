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
