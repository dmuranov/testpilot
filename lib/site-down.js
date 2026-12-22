// Is the app itself down? Juice Shop 2026-12-22 showed a full-page "Application
// error", later an empty shop whose server answered 503, and the report blamed
// the search box. When the app is down nothing else in the test means anything.

const DOWN_STATUS = (s) => s === 500 || (s >= 502 && s <= 504) || (s >= 520 && s <= 530);
const GATEWAY = (s) => (s >= 502 && s <= 504) || (s >= 520 && s <= 530);
const DOWN_TEXT = [
  /application error[\s\S]{0,200}(could not be served|check your logs|client-side exception)/i,
  /\b50[0234]\b[\s\S]{0,40}(bad gateway|service (temporarily )?unavailable|gateway time-?out|internal server error)/i,
  /(bad gateway|service (temporarily )?unavailable|gateway time-?out)[\s\S]{0,40}\b50[234]\b/i,
  /^\s*(service (temporarily )?unavailable|bad gateway|internal server error)\s*$/im,
  /error code:? 5(2\d|30)\b/i, /web server is down/i, /connection timed out[\s\S]{0,80}error code/i,
  /there isn'?t a github pages site here/i, /DEPLOYMENT_NOT_FOUND|deployment (has been|is) (disabled|paused)/i,
  /no such app[\s\S]{0,120}heroku/i, /site (is )?(not found|suspended)[\s\S]{0,80}(netlify|hosting)/i,
];

// One loaded page → why it counts as down, or ''. Error pages are short; a long
// page that merely mentions "503" is content.
export function looksDown({ status = 200, text = '' } = {}) {
  const t = String(text || '').trim();
  if (t.length > 1500) return '';
  // A robot check answers with 503 too; the app behind it is fine.
  if (/just a moment|checking your browser|verify(ing)? (that )?you are (a )?human|captcha|access denied/i.test(t)) return '';
  if (DOWN_TEXT.some((re) => re.test(t))) return t.replace(/\s+/g, ' ').slice(0, 140);
  if (DOWN_STATUS(Number(status))) return `the server answered with error ${status}`;
  return '';
}

// Opens the app's start page in its own tab. Returns null when the app is up, or
// { reason }. A "down" is only believed when it is still down after a pause.
export async function checkSiteUp(context, url, { waitMs = 10_000 } = {}) {
  const look = async () => {
    const page = await context.newPage();
    const failing = new Set();
    let origin = ''; try { origin = new URL(url).origin; } catch {}
    page.on('response', (r) => {
      try {
        if (!['xhr', 'fetch'].includes(r.request().resourceType())) return;
        if (new URL(r.url()).origin === origin && GATEWAY(r.status())) failing.add(r.status());
      } catch {}
    });
    try {
      let resp = null;
      try { resp = await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 30_000 }); }
      catch (e) {
        const m = String(e.message || '');
        if (/ERR_(NAME_NOT_RESOLVED|CONNECTION_REFUSED|ADDRESS_UNREACHABLE)/.test(m)) return 'the address does not answer';
        return '';   // slow or aborted: not proof that it is down
      }
      await page.waitForLoadState('networkidle', { timeout: 6000 }).catch(() => {});
      const text = await page.evaluate(() => document.body?.innerText || '').catch(() => '');
      const why = looksDown({ status: resp ? resp.status() : 200, text });
      if (why) return why;
      if (failing.size) return `the page opens, but the app's server answers with error ${[...failing][0]}, so its content does not load`;
      return '';
    } finally { await page.close().catch(() => {}); }
  };
  if (!(await look())) return null;
  await new Promise((r) => setTimeout(r, waitMs));
  const again = await look();
  return again ? { reason: again } : null;
}
