// "Book now" on a list of rooms opens the booking; the same words next to a form
// or a total ARE the booking. Both testers ask here before they press such a
// button. When in doubt the answer is no, and the test stops before it.
// Payment words (pay now, place order...) never get this far.

const PLAIN = /^(book( now)?|reserve( now)?|(book|reserve) (this|a) room)$/i;
// Hotel Planisphere 2026-12-23: "Reserve room" on every plan stopped both testers.
const NAMED = /^(book|reserve) ((this|a|an|your) )?(room|table|seat|stay|hotel|tour|class|appointment|ticket|spot|slot)$/i;

export const bareLabel = (s) => String(s || '').replace(/\s*\[[^\]]*\]\s*$/, '').replace(/\s+/g, ' ').trim();   // the tester adds "[which card]"

// Runs in the page.
export function bookingPageInPage({ label, totalSrc }) {
  const seen = (e) => e.getClientRects().length > 0 && getComputedStyle(e).visibility !== 'hidden';
  const any = (sel) => [...document.querySelectorAll(sel)].some(seen);
  const norm = (s) => String(s || '').replace(/\s+/g, ' ').trim().toLowerCase();
  return {
    details: any('input[type="email"], input[type="tel"], input[type="password"], input[autocomplete^="cc-"], input[name*="card" i], input[name*="first" i], input[name*="last" i], input[name*="phone" i], input[name*="email" i], iframe[src*="stripe"], iframe[src*="paypal"]'),
    total: new RegExp(totalSrc, 'i').test((document.body?.innerText || '').slice(0, 8000)),
    fields: any('input:not([type=hidden]):not([type=search]):not([type=submit]):not([type=button]), select, textarea'),
    same: [...document.querySelectorAll('a,button,[role=button],input[type=submit]')].filter((e) => seen(e) && norm(e.innerText || e.value) === norm(label)).length,
  };
}

export async function isBookingEntry(page, target, totalSrc) {
  const label = bareLabel(target);
  const plain = PLAIN.test(label);
  if (!plain && !NAMED.test(label)) return false;
  const p = await page.evaluate(bookingPageInPage, { label, totalSrc }).catch(() => null);
  if (!p || p.details || p.total) return false;
  // "Reserve table" can also be the last button of a short form: only a list of
  // them, or a page with nothing to fill in, is clearly the way in.
  return plain || p.same >= 2 || !p.fields;
}
