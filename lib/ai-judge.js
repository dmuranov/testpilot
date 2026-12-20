// AI judges: the general replacement for word-list rules about "did it work".
//
// Until 2026-12-20 a step "passed" when the click did not throw, and a run
// "passed" when the agent said done with no confirmed bug. Each new app found a
// new way for that to be wrong (wrong product opened, stuck on "Continue as
// Guest", cart with qty 3). Two checks that look at the SCREEN instead:
//
//  1. stepCheck  — after each click: did the screen change the way the tester
//     meant it to? Only a clear WRONG turns the step into a retry.
//  2. goalCheck  — at the end: is every thing the user asked for shown by a
//     screenshot or a passed check? Only "yes" with proof is a pass.
//
// This file holds the prompts and the answer parsing (pure, unit-tested);
// server.js does the screenshots and the API calls.

const clip = (s, n) => String(s ?? '').replace(/\s+/g, ' ').trim().slice(0, n);

// The user's own words, without the rule text TestPilot appends for the agent.
export function userGoal(scenario) {
  return clip(String(scenario || '')
    .split('(Repeatable run:')[0]
    .split(/\bRules for this (?:checkout|booking|test)\b/i)[0], 1200);
}

export function parseJsonAnswer(text) {
  const raw = String(text || '').replace(/```json\s*|```/g, '').trim();
  const m = raw.match(/\{[\s\S]*\}/);
  try { return JSON.parse(m ? m[0] : raw); } catch { return null; }
}

// ── 1. step check ─────────────────────────────────────────────────────────
// Clicks that only open/close something small are still checked: the model
// sees the intention line, so "open the bag" + bag drawer open = DONE.
export function stepCheckPrompt({ scenario, intent, target, outcome, urlBefore, urlAfter }) {
  return `You check one step of an automated website test. The screenshot shows the screen right AFTER the step.

What the user wants tested: "${userGoal(scenario)}"
What the tester meant to do in this step: "${clip(intent, 400) || '(not stated)'}"
What it clicked: "${clip(target, 200)}"
Page before: ${clip(urlBefore, 200) || '(unknown)'}
Page after: ${clip(urlAfter, 200) || '(unknown)'}
What the browser reported: "${clip(outcome, 300)}"

Did the click have the effect the tester meant?
- DONE: the screen shows that effect, or a normal next screen on the way to it (a menu, drawer, popup or new page that fits).
- WRONG: the screen clearly shows something DIFFERENT happened: a different item or page opened than the one meant, an error message, an empty cart when something was added, a quantity different from what was meant.
- UNSURE: you cannot tell from this screenshot.

Only answer WRONG when you can SEE it. A page still loading, or the effect being off-screen, is UNSURE.

Answer ONLY JSON: {"verdict":"DONE|WRONG|UNSURE","saw":"what the screen shows, in plain words, max 20 words"}`;
}

export function parseStepCheck(text) {
  const j = parseJsonAnswer(text);
  let verdict = String(j?.verdict || '').toUpperCase();
  if (!j) {
    const t = String(text || '').toUpperCase();
    verdict = /\bWRONG\b/.test(t) ? 'WRONG' : /\bDONE\b/.test(t) ? 'DONE' : 'UNSURE';
  }
  if (!['DONE', 'WRONG', 'UNSURE'].includes(verdict)) verdict = 'UNSURE';
  return { verdict, saw: clip(j?.saw || '', 200) };
}

// Steps worth checking: clicks and dropdown choices that the executor called a
// pass. Typing, scrolling, waiting and the tester's own checks are not.
export function wantsStepCheck(action, status) {
  return status === 'pass' && action && (action.action === 'click' || action.action === 'select_dropdown');
}

// ── 2. goal check ─────────────────────────────────────────────────────────
export function stepLog(steps, max = 40) {
  return (steps || []).slice(-max).map((s) =>
    `${s.step}. ${s.action}${s.target ? ` "${clip(s.target, 80)}"` : ''}${s.value && s.value !== '••••••••' ? ` = "${clip(s.value, 40)}"` : ''} -> ${s.status}: ${clip(s.outcome, 160)}`).join('\n');
}

export function goalCheckPrompt({ scenario, steps, stopBeforePay }) {
  return `You decide if an automated website test really did what the user asked. You get the user's request, the list of steps the tester took, and screenshots from the run (the last one is the final screen).

The user's request: "${userGoal(scenario)}"
${stopBeforePay ? 'The tester must STOP before paying. Stopping at the payment step, without paying, is what the user wants: it counts as done.\n' : ''}
Steps (number. action "target" -> result):
${stepLog(steps)}

For EACH thing the request asks for (pick an item, a quantity, a check on a page, a form, reaching a screen), look for proof: a screenshot that shows it, or a step whose result shows it. A step marked "retry" did NOT work. The tester saying it worked is NOT proof.

- "yes": every part of the request has proof.
- "no": a part clearly did not happen or the screens show something else (wrong item, wrong quantity, never reached the screen asked for, an error).
- "unsure": no sign of failure, but a part has no proof.

Write for a shop owner, not a programmer: short, plain words, no code, no CSS, no step numbers.

Answer ONLY JSON: {"met":"yes|no|unsure","proof":"what the screens show that matches the request","missing":"the part that has no proof or went wrong, empty if none"}`;
}

export function parseGoalCheck(text) {
  const j = parseJsonAnswer(text);
  let met = String(j?.met || '').toLowerCase();
  if (!['yes', 'no', 'unsure'].includes(met)) met = 'unsure';
  return { met, proof: clip(j?.proof || '', 400), missing: clip(j?.missing || '', 400) };
}

// Which screenshots the goal check sees: the tester's passed checks (they hold
// the "cart shows X" proof) and the last screens, newest last, at most `max`.
export function goalShots(steps, max = 4) {
  const ok = (s) => s && s.screenshot && s.status === 'pass';
  const verifies = (steps || []).filter((s) => ok(s) && s.action === 'verify').slice(-2);
  const last = (steps || []).filter((s) => ok(s) || (s && s.screenshot && s.action === 'done')).slice(-2);
  const seen = new Set();
  const out = [];
  for (const s of [...verifies, ...last]) {
    if (seen.has(s.screenshot)) continue;
    seen.add(s.screenshot); out.push(s);
  }
  return out.slice(-max);
}
