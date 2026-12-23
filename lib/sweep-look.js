// What a visitor could see change after a click, for the click-everything check.
// Asked only right before a button would be called dead. Three false "does
// nothing" on 2026-12-23: a cart counter going from 0 to 1 (same length of text),
// a preselected option, and a panel that slides in without new text.

// Runs in the page.
export function lookInPage() {
  const names = (e) => (typeof e?.className === 'string' ? e.className : '');
  let near = 0;
  for (const e of document.querySelectorAll('a,button,input,select,textarea,[role=button],[role=dialog]')) {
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
