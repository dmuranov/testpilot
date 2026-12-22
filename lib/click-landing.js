// Wrong-item landing check (Saleor 2026-12-18: the agent clicked "Apple Juice",
// the shop opened /products/banana-juice, and the step still counted as a pass —
// a rerun then replayed that same wrong click).
//
// After a click that navigated, compare the click's target words with the page
// it landed on. Flag it only when the landing page is clearly a DIFFERENT thing
// of the same kind: the heading shares a word with the target ("juice"), misses
// another target word ("apple"), and names something the target didn't
// ("banana"). Descriptive targets ("the first product"), category pages
// ("Sale Hoodie" -> "Sale") and pages without a heading are left alone.

const GENERIC = new Set([
  'the', 'and', 'for', 'with', 'from', 'your', 'this', 'that',
  'add', 'cart', 'basket', 'bag', 'buy', 'now', 'view', 'details', 'detail',
  'button', 'link', 'product', 'products', 'item', 'items', 'card', 'tile',
  'more', 'shop', 'see', 'open', 'click', 'select', 'image', 'icon', 'photo',
  'first', 'second', 'third', 'page', 'menu', 'tab', 'list', 'quick', 'show',
  'name', 'title', 'price', 'new', 'sale', 'learn', 'read', 'go', 'back',
]);

function stem(w) {
  if (w.length > 4 && w.endsWith('es') && /(ch|sh|x|s|z)es$/.test(w)) return w.slice(0, -2);
  if (w.length > 3 && w.endsWith('s') && !w.endsWith('ss')) return w.slice(0, -1);
  return w;
}

export function landingWords(s) {
  return [...new Set(String(s || '')
    .toLowerCase()
    .split(/[^\p{L}\p{N}]+/u)
    .filter((w) => w.length >= 3 && !/^\d+$/.test(w) && !GENERIC.has(w))
    .map(stem))];
}

// A link that only jumps down the page it is on ("/" -> "/#join") opened
// nothing, so there is no landing to compare (beblush.es 2026-12-22: "Help shape
// Blush" was called a wrong item). "#/orders" and "#!/orders" are routes of a
// hash-router app: a different page.
export function isSamePageJump(fromUrl, toUrl) {
  try {
    const a = new URL(fromUrl), b = new URL(toUrl);
    if (a.origin !== b.origin || a.pathname !== b.pathname || a.search !== b.search) return false;
    return ![a.hash, b.hash].some((h) => /^#!?\//.test(h));
  } catch { return false; }
}

// target: the click's target text. landing: { heading, title, url }.
// Returns null when fine/unknown, else { expected, got, missing, other }.
export function wrongItemLanding(target, landing = {}) {
  const want = landingWords(target);
  if (want.length < 2) return null;
  const heading = String(landing.heading || '').trim();
  if (!heading) return null;
  let slug = '';
  try { slug = decodeURIComponent(new URL(landing.url).pathname); } catch { slug = String(landing.url || ''); }
  const head = landingWords(heading);
  const seen = new Set([...head, ...landingWords(landing.title), ...landingWords(slug)]);
  const shared = want.filter((w) => seen.has(w));
  const missing = want.filter((w) => !seen.has(w));
  const other = head.filter((w) => !want.includes(w));
  if (!shared.length || !missing.length || !other.length) return null;
  return { expected: String(target).trim(), got: heading, missing, other };
}
