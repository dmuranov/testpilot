// Free runs cap the client's own test description at 100 words. The dashboard appends a fixed
// instruction to every scenario ("(Repeatable run: ...)" or "(Read-only run: ...)", ~70 words);
// that text is ours, not the client's, so it never counts towards the limit. Counting it refused
// an 80-word description as "over 100" (Formidium, 2026-10-08).
export const FREE_RUN_WORD_LIMIT = 100;

export function userScenarioWords(scenario) {
  const own = String(scenario || '').split(/\(\s*(?:Repeatable run|Read-only run):/)[0];
  return own.trim().split(/\s+/).filter(Boolean).length;
}

// A test needs something to check. Refused is only an instruction that is nothing
// but a sweep ("click every button"). Until 2026-12-24 a word list decided, and a
// button called "Check All" was read as "check everything". In doubt it runs: the
// AI finds out what is meant, and a run has a cost limit.
export function assessScenario(raw) {
  const s = String(raw || '').split('(Repeatable run:')[0].trim();
  const words = s.split(/\s+/).filter(Boolean);
  if (words.length < 4) return { ok: false, reason: 'too_short' };
  const sweep = /\b(click|press|tap|test|try|check|explore)\s+(on\s+)?(every|all|each)\b|\bevery\s+(button|bottom|workflow|page|link|screen|feature|form)\b|\btest\s+(everything|all)\b|\ball\s+(the\s+)?(buttons|bottoms|workflows|pages|links|screens)\b/i.test(s);
  if (!sweep) return { ok: true };
  // Any stated outcome, an assertion or how things are at the end.
  const hasGoal = /\b(verify|verif|check that|confirm|ensure|expect|should|must|assert|appears?|shows?|displays?|says?|listed|visible|created|saved|updated|deleted|receives?|redirects?|becomes?|turns?|changes?|is|are|has|have)\b/i.test(s);
  // A button's own name, written like one ("press Check All"), and longer stories.
  const named = /\b(Check|Select|Uncheck|Click|Test|Try) All\b/.test(s);
  return hasGoal || named || words.length > 25 ? { ok: true } : { ok: false, reason: 'no_goal' };
}
