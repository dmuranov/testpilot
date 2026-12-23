import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { chromium } from 'playwright';
import { isBookingEntry } from '../lib/booking-entry.js';

const TOTAL = 'grand total|total:?\\s*[$€£]\\s*\\d';
let browser, page;
before(async () => { browser = await chromium.launch(); page = await browser.newPage(); });
after(() => browser?.close());
const ask = async (html, label) => { await page.setContent(html); return isBookingEntry(page, label, TOTAL); };

test('on a list of rooms the button is the way in', async () => {
  const list = '<h4>Special</h4><a href="#">Reserve room</a><h4>Business</h4><a href="#">Reserve room</a>';
  assert.equal(await ask(list, 'Reserve room'), true);
  assert.equal(await ask(list, 'Reserve room [Business]'), true, 'with the card name the tester adds');
  assert.equal(await ask('<input type="date">' + list, 'Reserve room'), true, 'a date search above the list');
  assert.equal(await ask('<button>Book now</button>', 'Book now'), true);
});

test('next to a form or a total it is the booking itself: stop', async () => {
  for (const html of [
    '<input name="email"><button>Reserve room</button>',
    '<input type="date"><input type="number"><button>Reserve table</button>',
    '<select><option>19:00</option></select><button>Book table</button>',
    '<p>Total $160.00</p><button>Reserve room</button><button>Reserve room</button>',
    '<input type="email"><button>Book now</button>',
  ]) assert.equal(await ask(html, html.match(/<button>([^<]+)/)[1]), false, html);
});

test('payment words are never the way in', async () => {
  for (const l of ['Pay now', 'Place order', 'Confirm Reservation', 'Book and pay', 'Purchase']) assert.equal(await ask(`<button>${l}</button>`, l), false, l);
});
