// The link a client pastes can carry a query that decides what the page shows
// ("?utm_source=meta" opens the ad version of a landing page, "?plan=pro" a
// plan). The tester opens that link, then often navigates to "/" or "/#join",
// and the version the client asked about was gone (beblush.es 2026-12-22).
//
// Returns `target`, with the entry link's query put back when it points at the
// entry page itself and brings no query of its own. Anything else is untouched.
export function withEntryQuery(target, entryUrl) {
  try {
    const want = new URL(target), entry = new URL(entryUrl);
    if (!entry.search || want.search) return target;
    if (want.origin !== entry.origin || want.pathname !== entry.pathname) return target;
    want.search = entry.search;
    return want.href;
  } catch { return target; }
}

// Every page.goto of this run goes through withEntryQuery.
export function keepEntryQuery(page, entryUrl) {
  try { if (!new URL(entryUrl).search) return; } catch { return; }
  const goto = page.goto.bind(page);
  page.goto = (url, opts) => goto(withEntryQuery(url, entryUrl), opts);
}
