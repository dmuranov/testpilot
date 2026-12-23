// Adds up a cart the way a customer would: subtotal, then every line between it
// and the total. AcademyBugs 2026-12-22 showed $45.00 + $7.99 = $152.99 and the
// tester called it "displayed correctly".
//
// Built to stay quiet when in doubt: a total is only reported as wrong when NO
// combination of the lines in between (added, taken off, or already included)
// leads from the subtotal to the total.

const MONEY = /[-–−]?\s*(?:[$€£¥]|US\$|USD|EUR|GBP|CHF)?\s*[-–−]?\s*\d{1,3}(?:[.,\s]\d{3})*(?:[.,]\d{2})(?!\d)\s*(?:€|£|\$|USD|EUR|GBP|CHF|kr|zł)?/;
const SUBTOTAL = /^(?:cart|order|items?|products?|merchandise)?\s*(?:sub[-\s]?total|item total|items total|zwischensumme|sous[-\s]?total|subtotale)\b/i;
const TOTAL = /^(?:grand|order|cart|estimated|final|overall)?\s*(?:total|gesamtsumme|totale)(?:\s*(?:cost|amount|price|to pay|a pagar))?\s*(?:\([^)]*\))?\s*:?$/i;
// A line the shop has not worked out yet: the sum cannot be judged.
const OPEN = /calculat|to be (?:confirmed|determined)|\btbd\b|next step|at checkout|por calcular|berechnet|calcul[ée]/i;

export function parseMoney(s) {
  const m = String(s || '').match(/\d[\d.,\s]*\d|\d/);
  if (!m) return null;
  let n = m[0].replace(/\s/g, '');
  const dec = n.match(/[.,](\d{2})$/);
  n = dec ? n.slice(0, -3).replace(/[.,]/g, '') + '.' + dec[1] : n.replace(/[.,]/g, '');
  const v = Number(n);
  return Number.isFinite(v) ? v : null;
}

// Page text → [{ label, amount, raw }] in reading order. An amount belongs to the
// words before it, on the same line or the line above.
export function moneyLines(text) {
  const out = [];
  let label = '';
  for (const cell of String(text || '').split(/[\n\t]+/)) {
    const c = cell.replace(/\s+/g, ' ').trim();
    if (!c) continue;
    // "Eco Tax (-2.00):" is a name with a rate in it, not an amount.
    const bare = /[a-z]/i.test(c) ? c.replace(/\([^)]*\)/g, (x) => ' '.repeat(x.length)) : c;
    const m = bare.match(MONEY);
    if (!m) { label = c; out.push({ label: c, amount: null, raw: '' }); continue; }
    const before = c.slice(0, m.index).trim();
    out.push({ label: before || label, amount: parseMoney(m[0]), raw: m[0].trim() });
  }
  return out;
}

const near = (a, b) => Math.abs(a - b) < 0.021;   // rounding of a tax line
function reaches(start, parts, target) {
  let sums = [start];
  for (const p of parts) sums = sums.flatMap((s) => [s, s + p, s - p]);
  return sums.some((s) => near(s, target));
}

// null = the cart adds up, or there is nothing that can be judged.
export function wrongTotal(text) {
  const rows = moneyLines(text);
  let found = null;
  for (let i = 0; i < rows.length; i++) {
    if (rows[i].amount === null || !SUBTOTAL.test(rows[i].label)) continue;
    const parts = [];
    for (let j = i + 1; j < rows.length && j <= i + 24; j++) {
      const r = rows[j];
      if (SUBTOTAL.test(r.label) && r.amount !== null) break;
      if (OPEN.test(r.label)) break;
      if (r.amount === null) continue;
      if (!TOTAL.test(r.label)) { parts.push(r); if (parts.length > 7) break; continue; }
      if (!parts.length) break;                     // no lines in between: nothing explains or contradicts it
      if (reaches(rows[i].amount, parts.map((p) => p.amount), r.amount)) return null;   // one correct summary on the page is enough
      const sum = rows[i].amount + parts.reduce((s, p) => s + p.amount, 0);
      found = found || {
        subtotal: rows[i].raw, total: r.raw,
        parts: parts.map((p) => ({ label: p.label.replace(/:$/, ''), raw: p.raw })),
        expected: Number(sum.toFixed(2)),
        description: `The total does not add up: ${rows[i].label.replace(/:$/, '')} ${rows[i].raw}${parts.map((p) => `, ${p.label.replace(/:$/, '')} ${p.raw}`).join('')} should come to ${sum.toFixed(2)}, but ${r.label.replace(/:$/, '')} shows ${r.raw}.`,
      };
      break;
    }
  }
  return found;
}
