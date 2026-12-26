// Text that was cut in the middle of an emoji.
//
// An emoji is two characters in JavaScript. Page text is cut to a fixed length
// in many places ("the first 4000 characters"), and a cut between those two
// leaves half an emoji. The Claude API refuses the WHOLE request for that
// ("unpaired surrogate"), so the test ended before it began (seen 2026-12-25,
// a clinic page with an emoji on every button).
//
// Cleaning here, on the finished request, covers every cut there is and every
// one added later. Half an emoji carries no meaning, so it is simply dropped;
// whole emojis stay.
const HALF = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;

export function dropHalfEmoji(value) {
  if (typeof value === 'string') return value.isWellFormed() ? value : value.replace(HALF, '');
  if (Array.isArray(value)) {
    const out = value.map(dropHalfEmoji);
    return out.some((v, i) => v !== value[i]) ? out : value;
  }
  // Plain objects only; anything else (a Buffer, a stream) goes through as it is.
  if (value && Object.getPrototypeOf(value) === Object.prototype) {
    let out = value;
    for (const [k, v] of Object.entries(value)) {
      const clean = dropHalfEmoji(v);
      if (clean !== v) { if (out === value) out = { ...value }; out[k] = clean; }
    }
    return out;
  }
  return value;
}
