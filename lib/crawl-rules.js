// How TestPilot behaves while it looks around an app: it stays with the app, it
// sends nothing, and it says no to optional cookies. (2026-12-22 benchmark: one
// look wandered through a whole website around the app and cost €3.)

export const OUTSIDE_PAGES = 10;   // pages outside the app's folder that may still be opened (a shop's /cart next to /products/)

// The folder of the pasted page: "/app/dashboard" → "/app/", "/home" → "/",
// "/forms/html-form/" → itself. When signing in landed elsewhere, the whole site.
export function appFolder(url, landed = url) {
  try {
    const dir = new URL(url).pathname.replace(/[^/]*$/, '') || '/';
    return new URL(landed, url).pathname.startsWith(dir) ? dir : '/';
  } catch { return '/'; }
}
export const inFolder = (path, folder) => folder === '/' || String(path || '').split(/[?#]/)[0].startsWith(folder) || String(path || '').split(/[?#]/)[0] + '/' === folder;

// Is a page the look may open? Remembers the outside pages it allowed.
export function makeRoamer(folder, max = OUTSIDE_PAGES) {
  const outside = new Set();
  return (path) => {
    if (inFolder(path, folder)) return true;
    const p = String(path).split('?')[0];
    if (outside.has(p)) return true;
    if (outside.size >= max) return false;
    outside.add(p);
    return true;
  };
}

// Runs in the page: would clicking this label send a form? A search or an "add to
// cart" is part of looking around; a contact form, an order or a sign-up is not.
export function sendsFormInPage(label) {
  const clean = (s) => (s || '').replace(/\s+/g, ' ').trim().toLowerCase();
  const want = clean(label);
  if (!want) return false;
  if (/\b(search|filter|find|go|buscar|filtrar|suchen|chercher|cerca)\b|add to (cart|basket|bag)|añadir al|in den warenkorb|ajouter au/.test(want)) return false;
  const shown = (e) => e.getClientRects().length > 0;
  const fields = 'input:not([type=hidden]):not([type=submit]):not([type=button]):not([type=image]):not([type=reset]),textarea,select';
  const hit = [...document.querySelectorAll('button,input[type=submit],input[type=image],input[type=button],[role=button],a')]
    .filter((e) => shown(e) && [clean(e.tagName === 'INPUT' ? e.value : e.innerText), clean(e.getAttribute('aria-label'))].includes(want));
  return hit.some((e) => {
    const form = e.closest('form');
    if (form && [...form.querySelectorAll(fields)].some(shown) && ['submit', 'image'].includes(e.type)) return true;
    return /^(submit|send|send message|save|pay|pay now|place order|order now|confirm|confirm (order|booking|reservation)|book now|reserve now|subscribe|sign up|register|create account|enviar|guardar|pagar|confirmar|reservar|registrarse|suscribirse|senden|absenden|speichern|bezahlen|envoyer|payer|invia|paga)$/.test(want)
      && [...document.querySelectorAll(fields)].some(shown);
  });
}

// Runs in the page: marks the control that refuses optional cookies and says what
// it is: 'refuse', 'notice' (nothing to choose, only "OK"), 'hidden' (it only
// offers "accept", so the banner is taken out of the way without accepting), ''.
export function cookieChoiceInPage(mayHide) {
  const clean = (s) => (s || '').replace(/\s+/g, ' ').trim().toLowerCase().replace(/[.!→>]+$/, '').trim();
  const shown = (e) => e.getClientRects().length > 0 && getComputedStyle(e).visibility !== 'hidden';
  const REFUSE = /^((accept |allow |use )?(only |strictly )?(necessary|essential|required)( cookies)?( only)?|(reject|decline|deny|refuse|disable)( all| optional| non-essential)?( cookies)?|continue without accepting|solo (las )?(esenciales|necesarias)( cookies)?|(rechazar|denegar)( todo| todas)?( las cookies)?|continuar sin aceptar|(tout )?refuser( tout)?|continuer sans accepter|(alle )?ablehnen|nur (notwendige|erforderliche|essenzielle)( cookies)?( akzeptieren)?|rifiuta( tutt[oi])?|solo necessari|rejeitar( tudo| todos)?|(alles )?weigeren)$/;
  const ACCEPT = /^(accept|allow|agree|i agree|accept all|allow all|accept cookies|accept all cookies|allow all cookies|allow cookies|aceptar|aceptar todas|aceptar todo|alle akzeptieren|akzeptieren|tout accepter|accepter|accetta|accetta tutti|aceitar|aceitar todos)$/;
  const NOTICE = /^(ok|okay|got it|understood|entendido|vale|verstanden|compris|ho capito|dismiss|close)$/;
  document.querySelectorAll('[data-tp-cookie]').forEach((e) => e.removeAttribute('data-tp-cookie'));
  const boxOf = (e) => {
    for (let p = e.parentElement, i = 0; p && p !== document.body && i < 9; p = p.parentElement, i++) {
      const t = p.innerText || '';
      if (t.length > 3500) return null;
      if (/cookie|consent|galletas|datenschutz|tracking|gdpr|rgpd/i.test(t + ' ' + p.id + ' ' + p.className)) return p;
    }
    return null;
  };
  const all = [...document.querySelectorAll('button,a,[role=button],input[type=button],input[type=submit]')].filter(shown)
    .map((e) => ({ e, t: clean(e.tagName === 'INPUT' ? e.value : e.innerText) || clean(e.getAttribute('aria-label')) }));
  const pick = (re) => all.find((x) => re.test(x.t) && boxOf(x.e));
  const no = pick(REFUSE);
  if (no) { no.e.setAttribute('data-tp-cookie', '1'); return 'refuse'; }
  const yes = pick(ACCEPT);
  if (!yes) {
    const ok = pick(NOTICE);
    if (ok) { ok.e.setAttribute('data-tp-cookie', '1'); return 'notice'; }
    return '';
  }
  if (!mayHide) return '';
  let box = boxOf(yes.e), top = box;
  for (let p = box; p && p !== document.body; p = p.parentElement) if (['fixed', 'sticky'].includes(getComputedStyle(p).position)) top = p;
  top.style.setProperty('display', 'none', 'important');
  return 'hidden';
}

export async function refuseCookies(page, { mayHide = false } = {}) {
  const what = await page.evaluate(cookieChoiceInPage, mayHide).catch(() => '');
  if (what === 'refuse' || what === 'notice') {
    await page.locator('[data-tp-cookie]').first().click({ timeout: 2500 }).catch(() => {});
    await page.waitForTimeout(400);
  }
  return what;
}

// Button labels of a consent banner: never part of looking around.
export const CONSENT_LABEL = /^(accept|allow|reject|decline|deny)( all| only)?( cookies| necessary| essential)?$|^(essential|necessary) only$|^(ok|got it|aceptar( todas| todo)?|solo esenciales|rechazar( todas| todo)?|alle akzeptieren|ablehnen|tout accepter|tout refuser|manage (cookies|preferences)|cookie (settings|preferences))$/i;
