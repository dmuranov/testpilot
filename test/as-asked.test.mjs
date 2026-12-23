// Doing what was asked, and looking around politely: 2026-12-22 benchmark.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { chromium } from 'playwright';
import { appFolder, inFolder, makeRoamer, sendsFormInPage, refuseCookies, CONSENT_LABEL } from '../lib/crawl-rules.js';
import { quickRead, keepOwnWords } from '../lib/chat-understand.js';
import { parseGoalCheck } from '../lib/ai-judge.js';

let browser, page;
before(async () => { browser = await chromium.launch(); page = await browser.newPage(); });
after(() => browser?.close());

test('the app is the folder of the pasted page', () => {
  assert.equal(appFolder('https://x.com'), '/');
  assert.equal(appFolder('https://x.com/home'), '/');
  assert.equal(appFolder('https://x.com/pages/forms/html-form/'), '/pages/forms/html-form/');
  assert.equal(appFolder('https://x.com/tutorials/demo/index.html'), '/tutorials/demo/');
  assert.equal(appFolder('https://x.com/account/login/', 'https://x.com/dashboard'), '/');
  assert.ok(inFolder('/demo/cart?x=1', '/demo/') && inFolder('/demo', '/demo/') && !inFolder('/blog/', '/demo/'));
});

test('a few pages outside the folder, then no more', () => {
  const may = makeRoamer('/demo/', 2);
  assert.ok(may('/demo/a') && may('/x') && may('/y') && may('/x'));
  assert.equal(may('/z'), false);
  assert.ok(may('/demo/b'));
});

test('looking around never sends a form', async () => {
  await page.setContent('<form><input name=a><button>Contact us now</button></form><form><input name=q><button>Search</button></form><form><input type=number value=1><button>Add to cart</button></form><button>New project</button><button>Send</button>');
  const sends = (l) => page.evaluate(sendsFormInPage, l);
  assert.equal(await sends('Contact us now'), true);
  assert.equal(await sends('Send'), true);
  assert.equal(await sends('Search'), false);
  assert.equal(await sends('Add to cart'), false);
  assert.equal(await sends('New project'), false);
});

test('optional cookies are refused, and "Book now" is not a cookie button', async () => {
  const html = (b) => `<p id=o></p><button onclick="o.textContent+='book'">Book now</button><div id=c style="position:fixed;bottom:0"><p>We use cookies.</p>${b.map((t) => `<button onclick="o.textContent+=this.textContent">${t}</button>`).join('')}</div>`;
  await page.setContent(html(['Allow all', 'Necessary only']));
  assert.equal(await refuseCookies(page), 'refuse');
  assert.equal(await page.textContent('#o'), 'Necessary only');
  await page.setContent(html(['Got it']));
  assert.equal(await refuseCookies(page), 'notice');
  await page.setContent(html(['Accept all']));
  assert.equal(await refuseCookies(page), '');
  assert.equal(await refuseCookies(page, { mayHide: true }), 'hidden');
  assert.equal(await page.isVisible('#c'), false);
  assert.equal(await page.textContent('#o'), '');
  await page.setContent('<button>Reject</button><p>Expense report</p>');
  assert.equal(await refuseCookies(page), '', 'a Reject button without a cookie banner is the app itself');
  assert.ok(CONSENT_LABEL.test('Allow all') && !CONSENT_LABEL.test('Accept order'));
});

test('a typed flow runs in the client\'s own words', () => {
  const ctx = { options: [{ label: 'Journey test' }, { label: 'Checkout' }], canDescribe: true };
  const flow = 'Open the shop, add the blue hoodie to the cart, go to checkout and check the total';
  assert.equal(quickRead('menu', flow, ctx), null);
  for (const a of [{ action: 'choose', index: 2 }, { action: 'unclear' }, { action: 'answer', reply: 'I did not understand.' }]) assert.deepEqual(keepOwnWords(a, flow, ctx), { action: 'describe' });
  const q = 'how much does it cost to test my shop every single day';
  assert.equal(keepOwnWords({ action: 'answer', reply: '15 euro' }, q, ctx).action, 'answer');
  assert.deepEqual(keepOwnWords({ action: 'choose', index: 2 }, 'the checkout one', ctx), { action: 'choose', index: 2 });
});

test('a workaround is part of the answer', () => {
  assert.equal(parseGoalCheck('{"met":"yes","differs":"Blue was sold out, so I picked red."}').differs, 'Blue was sold out, so I picked red.');
  assert.equal(parseGoalCheck('{"met":"yes","differs":""}').differs, undefined);
  assert.equal(parseGoalCheck('{"met":"yes","differs":"None"}').differs, undefined);
});
