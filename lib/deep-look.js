// What stands on the page but not in its plain text or not on the screenshot:
// pages inside the page (frames), and tables or lists with a scrollbar of their own.
// 2026-12-25: a search box inside a frame could not be typed in, and a table that
// shows 5 of its 9 rows could not be added up.

const clip = (s, n) => String(s ?? '').replace(/\s+/g, ' ').trim().slice(0, n);

// The frames a customer sees as part of the app. Advertisements change by
// themselves and would look like an answer of the app, so other sites stay out.
export async function appFrames(page) {
  const out = [];
  for (const f of page.frames()) {
    if (f === page.mainFrame() || out.length >= 6) continue;
    try {
      const u = f.url(), own = /^about:/.test(u) || new URL(u).host === new URL(page.url()).host;
      if (!own) continue;
      const el = await f.frameElement(), box = await el.boundingBox();
      if (!box || box.width < 120 || box.height < 50) continue;
      if (/google_ads|aswift|adsbygoogle|doubleclick/i.test(await el.evaluate((e) => e.id + ' ' + e.name))) continue;
      out.push(f);
    } catch {}
  }
  return out;
}

export async function framesText(page) {
  if (page.frames().length < 2) return '';
  const parts = [];
  // With what stands in the boxes: an amount that went from $5.00 to $30.00 inside a
  // frame was read rightly five times and refused as proof (2026-12-25).
  for (const f of await appFrames(page)) parts.push(await f.evaluate(() => {
    const held = [...document.querySelectorAll('input,textarea,select')]
      .filter((e) => e.getClientRects().length && !['hidden', 'password', 'checkbox', 'radio', 'file', 'button', 'submit', 'reset', 'image'].includes(e.type))
      .map((e) => (e.tagName === 'SELECT' ? e.selectedOptions[0]?.textContent : e.value) || '').map((v) => v.trim()).filter(Boolean);
    return [document.body?.innerText || '', ...held].join('\n');
  }).catch(() => ''));
  return parts.map((t) => t.trim()).filter(Boolean).join('\n').slice(0, 20000);
}

// The same look at every frame of the app, joined.
export async function inFrames(page, look) {
  if (page.frames().length < 2) return '';
  const parts = [];
  for (const f of await appFrames(page)) parts.push(await f.evaluate(look).catch(() => ''));
  return parts.filter(Boolean).join('\n').slice(0, 20000);
}

// The frame the cursor is in.
export async function focusedFrame(page) {
  let f = page.mainFrame();
  for (let i = 0; i < 4; i++) {
    const h = await f.evaluateHandle(() => document.activeElement).catch(() => null);
    const inner = await h?.asElement()?.contentFrame().catch(() => null);
    if (!inner) return f;
    f = inner;
  }
  return f;
}

// The words of the page around a phrase, also those that are scrolled out of sight.
export async function readAround(page, phrase, max = 1800) {
  const all = [await page.evaluate(() => document.body?.innerText || '').catch(() => ''), await framesText(page)].filter(Boolean).join('\n')
    .split('\n').map((l) => l.replace(/\s+/g, ' ').trim()).filter(Boolean).join(' | ');
  const want = clip(phrase, 120).toLowerCase(), at = want ? all.toLowerCase().indexOf(want) : 0;
  if (at < 0) return { ok: false, said: `"${clip(phrase, 80)}" is not in the text of this page. Read near a word that you see on the screenshot.` };
  const from = Math.max(0, at - Math.round(max / 2)), text = all.slice(from, from + max);
  return { ok: true, said: `The text of the page there: "${from ? '…' : ''}${text}${from + max < all.length ? '…' : ''}"` };
}
