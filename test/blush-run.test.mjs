// What went wrong in the beblush.es run of 2026-12-22, one test per cause.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { chromium } from 'playwright';
import { withEntryQuery, keepEntryQuery } from '../lib/entry-query.js';
import { isSamePageJump } from '../lib/click-landing.js';
import { quickRead, looksLikeFlow, parseUnderstanding, understandPrompt } from '../lib/chat-understand.js';
import { pickNativeSelect } from '../lib/native-select.js';

const AD = 'https://shop.test/?utm_source=meta&utm_medium=paid';

test('the entry page keeps the query of the pasted link', () => {
  assert.equal(withEntryQuery('https://shop.test/', AD), AD);
  assert.equal(withEntryQuery('https://shop.test/#en', AD), AD + '#en');
});

test('other pages, other sites, own queries and plain links are untouched', () => {
  for (const u of ['https://shop.test/cart', 'https://other.test/', 'https://shop.test/?page=2', 'about:blank'])
    assert.equal(withEntryQuery(u, AD), u);
  assert.equal(withEntryQuery('https://shop.test/#en', 'https://shop.test/'), 'https://shop.test/#en');
});

test('keepEntryQuery wraps goto and passes the options on', async () => {
  const seen = [];
  const page = { goto: async (u, o) => { seen.push([u, o]); } };
  keepEntryQuery(page, AD);
  await page.goto('https://shop.test/', { timeout: 5 });
  assert.deepEqual(seen, [[AD, { timeout: 5 }]]);
});

test('a jump down the same page is not a landing; a hash route is', () => {
  assert.equal(isSamePageJump('https://shop.test/#en', 'https://shop.test/#join'), true);
  assert.equal(isSamePageJump('https://shop.test/', 'https://shop.test/#join'), true);
  assert.equal(isSamePageJump('https://shop.test/#/products', 'https://shop.test/#/products/2'), false);
  assert.equal(isSamePageJump('https://shop.test/', 'https://shop.test/#!/cart'), false);
  assert.equal(isSamePageJump('https://shop.test/', 'https://shop.test/p/banana'), false);
  assert.equal(isSamePageJump('https://shop.test/?p=1', 'https://shop.test/?p=2'), false);
});

const FLOW = 'Open the page like a visitor from an ad, click the link that asks to fill in the form, and answer the survey questions.';
const options = [{ label: 'Journey test' }, { label: 'Security check' }];

test('a flow typed into the test list is a flow, only where one can be described', () => {
  assert.equal(quickRead('menu', FLOW, { options, canDescribe: true }), null);
  assert.equal(looksLikeFlow(FLOW, { canDescribe: true }), true);
  assert.equal(looksLikeFlow(FLOW, {}), false);
  assert.equal(looksLikeFlow('what is the difference between the journey test and the other one?', { canDescribe: true }), false);
  assert.equal(looksLikeFlow('hmm ok', { canDescribe: true }), false);
  assert.deepEqual(parseUnderstanding('menu', '{"action":"describe"}', { options, canDescribe: true }), { action: 'describe' });
  assert.deepEqual(parseUnderstanding('menu', '{"action":"describe"}', { options }), { action: 'unclear' });
  assert.match(understandPrompt('menu', FLOW, { options, canDescribe: true }), /"describe"/);
  assert.doesNotMatch(understandPrompt('menu', FLOW, { options }), /"describe"/);
});

const opts = (...o) => o.map((x) => `<option value="${x === 'Choose your answer' ? '' : x}">${x}</option>`).join('');
const WRAPPED = `<form><div class="fields">
  <label>Would you stay at Blush?<select name="intent">${opts('Choose your answer', 'Definitely', 'Not sure')}</select></label>
  <label>Which room appeals to you?<select name="room">${opts('Not sure', 'Classic — €110/night', 'Superior — €130/night')}</select></label>
  <label>Typical holiday length<select name="stay">${opts('Not sure', '1–2 nights', '3–4 nights')}</select></label></div></form>`;
const LINKED = `<div><label for="a">Client</label><select id="a" name="a">${opts('Ana', 'Ben')}</select></div>
  <div><label for="b">Team</label><select id="b" name="b">${opts('Red', 'Blue')}</select></div>`;
const LOOSE = `<div><div><label>Client</label><select name="a">${opts('Ana', 'Ben')}</select></div>
  <div><label>Team</label><select name="b">${opts('Red', 'Blue')}</select></div></div>`;

test('native selects: each field answers to its own label', { skip: !fs.existsSync(chromium.executablePath()) && 'no browser installed' }, async () => {
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage();
    const pick = async (html, label, want, anyMode = false) => {
      await page.setContent(html);
      const r = await page.evaluate(pickNativeSelect, { label, want, anyMode, ctx: null });
      const name = await page.evaluate(() => document.querySelector('[data-tp-nselect]')?.name || null);
      return [name, r && (r.text || r.available)];
    };
    assert.deepEqual(await pick(WRAPPED, 'Would you stay at Blush?', 'Definitely'), ['intent', 'Definitely']);
    assert.deepEqual(await pick(WRAPPED, 'Which room appeals to you?', 'Superior Room'), ['room', 'Superior — €130/night']);
    assert.deepEqual(await pick(WRAPPED, 'Typical holiday length', '3–4 nights'), ['stay', '3–4 nights']);
    assert.deepEqual(await pick(WRAPPED, 'room', '', true), ['room', 'Not sure']);
    assert.deepEqual(await pick(WRAPPED, 'Typical holiday length', 'Forever'), [null, ['Not sure', '1–2 nights', '3–4 nights']]);
    assert.deepEqual(await pick(WRAPPED, 'Shoe size', '42'), [null, null]);
    for (const html of [LINKED, LOOSE]) {
      assert.deepEqual(await pick(html, 'Team', 'Blue'), ['b', 'Blue']);
      assert.deepEqual(await pick(html, 'Select client', 'Ben'), ['a', 'Ben']);
    }
  } finally { await browser.close(); }
});
