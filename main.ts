// Fastest Log Secret Redactor: Mask PII & Keys (make.fun)
//
// The brief asks for three global regex replacements, in this exact order,
// over the whole log text:
//   1. /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g            -> [KEY]
//   2. /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g -> [EMAIL]
//   3. /\b(?:\d{4}[- ]?){3}\d{4}\b/g                -> [CARD]
// with every other byte left untouched.
//
// Two observations make this fast without changing the result by one byte:
//
// * The input is valid UTF-8 and every character the patterns name is ASCII,
//   so the text can be handled as latin1: one byte becomes one character,
//   bytes >= 0x80 stay non-word characters exactly as decoded non-ASCII
//   characters are for these patterns (no u flag), and writing latin1 back
//   reproduces the untouched bytes exactly. That skips UTF-8 decode/encode.
//
// * The email regex is the expensive pass: at every position inside a long
//   word the engine greedily eats the local part, fails to find '@', and
//   backtracks. But a match is fully determined by its '@': the local part
//   is the maximal run of [A-Za-z0-9._%+-] right before it (a match cannot
//   span an earlier '@'), and the greedy domain [A-Za-z0-9.-]+\.[A-Za-z]{2,}
//   ends at the rightmost dot in the domain run that has at least two
//   letters after it, taking all of those letters. Scanning '@' positions
//   with indexOf and checking those two runs is linear and gives exactly
//   the regex's leftmost, greedy matches, resuming after each match just
//   like replace with the g flag. Keys and cards keep the native regex,
//   which is already fast for them; \w is [A-Za-z0-9_] without the u flag,
//   so [\w-] is the key pattern's [A-Za-z0-9_-].

import { readdirSync, readFileSync, writeFileSync } from 'node:fs';

// Plain JavaScript in a .ts file: no type annotations, so Node's
// type-stripping has nothing to transform before running it.
function redactEmails(s) {
  let pos = 0; // search for the next '@' from here
  let last = 0; // output is built from s[last..] plus replacements
  let parts = null;
  for (;;) {
    const at = s.indexOf('@', pos);
    if (at < 0) break;
    // Local part: maximal run of [A-Za-z0-9._%+-] ending just before '@',
    // never reaching back before pos (the end of the previous match).
    let i = at - 1;
    while (i >= pos) {
      const c = s.charCodeAt(i);
      if (
        (c >= 65 && c <= 90) || // A-Z
        (c >= 97 && c <= 122) || // a-z
        (c >= 48 && c <= 57) || // 0-9
        c === 46 || // .
        c === 95 || // _
        c === 37 || // %
        c === 43 || // +
        c === 45 // -
      ) {
        i--;
      } else {
        break;
      }
    }
    const start = i + 1;
    if (start === at) {
      pos = at + 1; // empty local part: no match at this '@'
      continue;
    }
    // Domain run: maximal [A-Za-z0-9.-] starting after '@'.
    let d = at + 1;
    for (;;) {
      const c = s.charCodeAt(d);
      if (
        (c >= 65 && c <= 90) ||
        (c >= 97 && c <= 122) ||
        (c >= 48 && c <= 57) ||
        c === 46 || // .
        c === 45 // -
      ) {
        d++;
      } else {
        break;
      }
    }
    // Greedy domain: the rightmost dot with at least one domain character
    // before it (p >= at + 2) and at least two letters after it wins; the
    // match ends after that whole letter run.
    let end = -1;
    for (let p = d - 1; p >= at + 2; p--) {
      if (s.charCodeAt(p) !== 46) continue; // '.'
      let t = p + 1;
      for (;;) {
        const c = s.charCodeAt(t);
        if ((c >= 65 && c <= 90) || (c >= 97 && c <= 122)) t++;
        else break;
      }
      if (t - p >= 3) {
        end = t;
        break;
      }
    }
    if (end < 0) {
      pos = at + 1; // no valid domain here; a later '@' may still match
      continue;
    }
    if (parts === null) parts = [];
    parts.push(s.slice(last, start), '[EMAIL]');
    last = end;
    pos = end;
  }
  if (parts === null) return s;
  parts.push(s.slice(last));
  return parts.join('');
}

const inputDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outputDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
const name = readdirSync(inputDir)[0];
const text = readFileSync(inputDir + '/' + name, 'latin1');
const redacted = redactEmails(
  text.replace(/(?:sk|pk|mfk)_[\w-]{12,}/g, '[KEY]'),
).replace(/\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b/g, '[CARD]');
const outName = name.endsWith('.in') ? name.slice(0, -3) + '.out' : name + '.out';
writeFileSync(outputDir + '/' + outName, redacted, 'latin1');
