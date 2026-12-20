import { test } from 'node:test';
import assert from 'node:assert/strict';
import { userGoal, parseStepCheck, wantsStepCheck, parseGoalCheck, goalShots, goalCheckPrompt, stepCheckPrompt } from '../lib/ai-judge.js';

test('userGoal keeps the user words and drops the rules TestPilot appends', () => {
  const s = 'Buy a product and stop before paying. Rules for this checkout: add each item ONCE. (Repeatable run: x)';
  assert.equal(userGoal(s), 'Buy a product and stop before paying.');
});

test('step check answers: JSON, fenced JSON, loose text, nonsense', () => {
  assert.deepEqual(parseStepCheck('{"verdict":"WRONG","saw":"Banana Juice page"}'), { verdict: 'WRONG', saw: 'Banana Juice page' });
  assert.equal(parseStepCheck('```json\n{"verdict":"done","saw":"cart open"}\n```').verdict, 'DONE');
  assert.equal(parseStepCheck('The verdict is WRONG because').verdict, 'WRONG');
  assert.equal(parseStepCheck('{"verdict":"MAYBE"}').verdict, 'UNSURE');
  assert.equal(parseStepCheck('').verdict, 'UNSURE');
});

test('only passed clicks and dropdown choices are step-checked', () => {
  assert.equal(wantsStepCheck({ action: 'click' }, 'pass'), true);
  assert.equal(wantsStepCheck({ action: 'select_dropdown' }, 'pass'), true);
  assert.equal(wantsStepCheck({ action: 'click' }, 'retry'), false);
  assert.equal(wantsStepCheck({ action: 'fill' }, 'pass'), false);
  assert.equal(wantsStepCheck({ action: 'verify' }, 'pass'), false);
});

test('goal check answers default to unsure, never to yes', () => {
  assert.equal(parseGoalCheck('{"met":"yes","proof":"cart shows Apple Juice x1"}').met, 'yes');
  assert.equal(parseGoalCheck('{"met":"no","missing":"quantity was 3"}').missing, 'quantity was 3');
  assert.equal(parseGoalCheck('garbage').met, 'unsure');
  assert.equal(parseGoalCheck('{"met":"probably"}').met, 'unsure');
});

test('goal screenshots: passed checks plus the last screens, no duplicates, max 4', () => {
  const steps = [
    { step: 1, action: 'click', status: 'pass', screenshot: 'a.png' },
    { step: 2, action: 'verify', status: 'pass', screenshot: 'b.png' },
    { step: 3, action: 'click', status: 'retry', screenshot: 'c.png' },
    { step: 4, action: 'verify', status: 'pass', screenshot: 'd.png' },
    { step: 5, action: 'click', status: 'pass', screenshot: 'e.png' },
    { step: 6, action: 'done', status: 'pass', screenshot: 'f.png' },
  ];
  assert.deepEqual(goalShots(steps).map((s) => s.screenshot), ['b.png', 'd.png', 'e.png', 'f.png']);
  assert.ok(!goalShots(steps).some((s) => s.screenshot === 'c.png'));
});

test('prompts carry the request, the steps and the stop-before-pay rule', () => {
  const p = goalCheckPrompt({ scenario: 'Buy one Apple Juice', steps: [{ step: 3, action: 'click', target: 'Apple Juice', status: 'retry', outcome: 'WRONG ITEM' }], stopBeforePay: true });
  assert.match(p, /Buy one Apple Juice/);
  assert.match(p, /3\. click "Apple Juice" -> retry: WRONG ITEM/);
  assert.match(p, /STOP before paying/);
  assert.doesNotMatch(goalCheckPrompt({ scenario: 'x', steps: [] }), /STOP before paying/);
  assert.match(stepCheckPrompt({ scenario: 'x', intent: 'open the Apple Juice product', target: 'Apple Juice' }), /open the Apple Juice product/);
});
