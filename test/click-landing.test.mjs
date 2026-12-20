import { test } from 'node:test';
import assert from 'node:assert/strict';
import { wrongItemLanding, landingWords } from '../lib/click-landing.js';

test('Saleor 2026-12-18: clicked Apple Juice, landed on Banana Juice', () => {
  const r = wrongItemLanding('Apple Juice', { heading: 'Banana Juice', title: 'Banana Juice | Saleor', url: 'https://demo.saleor.io/default-channel/products/banana-juice' });
  assert.ok(r);
  assert.deepEqual(r.missing, ['apple']);
  assert.deepEqual(r.other, ['banana']);
});

test('right product passes, also with price and button words in the target', () => {
  assert.equal(wrongItemLanding('Apple Juice', { heading: 'Apple Juice', url: 'https://x.io/products/apple-juice' }), null);
  assert.equal(wrongItemLanding('Apple Juice $4.99 product card', { heading: 'Apple Juice (1 L)', url: 'https://x.io/p/42' }), null);
  assert.equal(wrongItemLanding('Grey Jacket', { heading: 'Grey jackets', url: 'https://x.io/p/1' }), null);
});

test('product name only in the URL or title still counts as found', () => {
  assert.equal(wrongItemLanding('Apple Juice', { heading: 'Juice — organic', title: 'Apple Juice', url: 'https://x.io/p/1' }), null);
});

test('left alone: one-word targets, descriptive targets, category pages, no heading', () => {
  assert.equal(wrongItemLanding('Juice', { heading: 'Banana Juice', url: 'https://x.io/' }), null);
  assert.equal(wrongItemLanding('the first product in the list', { heading: 'Banana Juice', url: 'https://x.io/' }), null);
  assert.equal(wrongItemLanding('Hoodie Collection', { heading: 'Hoodie', url: 'https://x.io/c/hoodie' }), null);
  assert.equal(wrongItemLanding('Apple Juice', { heading: '', url: 'https://x.io/products/banana-juice' }), null);
  assert.equal(wrongItemLanding('Proceed to checkout', { heading: 'Checkout', url: 'https://x.io/checkout' }), null);
});

test('words: lowercase, no numbers, no button words, simple plurals', () => {
  assert.deepEqual(landingWords('Add Apple Juices to cart 12'), ['apple', 'juice']);
});
