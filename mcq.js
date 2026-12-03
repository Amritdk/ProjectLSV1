/* mcq.js — automatic MCQ builder. */

const DEV_DIGITS = '०१२३४५६७८९';

function toAsciiDigits(s) {
  return String(s).replace(/[०-९]/g, d => DEV_DIGITS.indexOf(d));
}
function toDevDigits(s) {
  return String(s).replace(/\d/g, d => DEV_DIGITS[parseInt(d, 10)]);
}

function shuffleInPlace(arr) {
  for (let i = arr.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}

function getNumericValue(s) {
  const m = toAsciiDigits(String(s)).match(/-?\d+(?:\.\d+)?/);
  return m ? parseFloat(m[0]) : null;
}

function answerShape(s) {
  s = String(s).trim();
  const hasDigit = /[\d०-९]/.test(s);   // ← KEY FIX: matches ASCII + Devanagari digits
  return {
    hasDigit,
    numericValue: hasDigit ? getNumericValue(s) : null,
    isDevanagari: /[\u0900-\u097F]/.test(s),
    len: s.length,
    bucket: s.length <= 8 ? 'short' : s.length <= 30 ? 'med' : 'long'
  };
}

function shapeCompatible(correct, candidate) {
  const a = answerShape(correct), b = answerShape(candidate);

  // ═══ KEY FIX ═══
  // A text answer ("काठमाडौं") and a numeric/date answer ("२०७२")
  // are NEVER compatible. Reject immediately.
  if (a.hasDigit !== b.hasDigit) return false;

  // Length buckets
  if (a.bucket === 'short' && b.bucket === 'long') return false;
  if (a.bucket === 'long' && b.bucket === 'short') return false;

  // Same script (all Devanagari OR all non-Devanagari)
  if (a.isDevanagari !== b.isDevanagari) return false;

  // If both have numbers, their magnitude must be in the same ballpark
  // (prevents "७" pairing with "२०७२" or "८८४८")
  if (a.hasDigit && b.hasDigit && a.numericValue > 0 && b.numericValue > 0) {
    const ratio = Math.max(a.numericValue, b.numericValue) / Math.min(a.numericValue, b.numericValue);
    if (ratio > 100) return false;
  }

  return true;
}

function numericDistractors(answer) {
  const original = String(answer);
  const ascii = toAsciiDigits(original);
  const m = ascii.match(/(-?\d+(?:\.\d+)?)/);
  if (!m) return [];
  const n = parseFloat(m[1]);
  const wasDevanagari = /[०-९]/.test(original);

  // Year-like range (1900–2200) → nearby years; otherwise multiplicative/offset
  const isYearRange = n >= 1900 && n <= 2200;
  const variants = isYearRange
    ? [n + 1, n - 1, n + 5, n - 5, n + 2, n - 2, n + 10, n - 10]
    : [n * 2, n / 2, n + 1, n - 1, n + 10, n - 10];

  const seen = new Set([original.trim()]);
  const out = [];
  for (const v of variants) {
    if (!isFinite(v) || v <= 0 || v === n) continue;
    const rounded = Number.isInteger(n) ? Math.round(v) : Math.round(v * 100) / 100;
    let candidate = ascii.replace(m[1], String(rounded)).trim();
    if (wasDevanagari) candidate = toDevDigits(candidate);
    if (seen.has(candidate)) continue;
    seen.add(candidate);
    out.push(candidate);
    if (out.length >= 4) break;
  }
  return out;
}

// ---------- question / answer typing (keeps options of the right kind) ----------
const NUM_WORD_RE = /^(zero|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen|fifteen|sixteen|seventeen|eighteen|nineteen|twenty|thirty|forty|fifty|sixty|seventy|eighty|ninety|hundred|thousand|first|second|third|fourth|fifth)\b/i;
const UNIT_RE = /(light[- ]?years?|years?|days?|hours?|minutes?|seconds?|months?|km\/s|km|kilomet(?:er|re)s?|miles?|met(?:er|re)s?|kg|tons?|degrees?|celsius|percent|%|billion|million|thousand|वर्ष|दिन|घण्टा|मिनेट|सेकेन्ड|किलोमिटर|कि\.मि\.|मिटर)/i;

const coreOf = s => String(s).replace(/\([^)]*\)/g, ' ').replace(/\s+/g, ' ').trim();   // answer without "(…)" notes
const hasNum = s => /[\d०-९]/.test(s) || NUM_WORD_RE.test(String(s).trim());
const normKey = s => toAsciiDigits(String(s)).toLowerCase().replace(/[^a-z0-9\u0900-\u097F]+/g, ' ').trim();
const tokensOf = s => normKey(s).split(' ').filter(Boolean);
const unitOf = a => { const m = String(a).toLowerCase().match(UNIT_RE); return m ? m[1].replace(/s$/, '').replace(/[- ]/g, '') : ''; };

function stemType(text) {
  const s = String(text).toLowerCase();
  if (/\b(how many|how much|how long|how far|how old|how fast|how big|how high|how deep|how hot|how tall)\b|approximately how/.test(s) || /कति/.test(s)) return 'count';
  if (/\b(who|whom|whose)\b|कसले|कसको|को हुन्|को थिए/.test(s)) return 'who';
  if (/\b(when|what year|which year|in which year|what date)\b|कहिले|कुन वर्ष|कुन साल|कुन शताब्दी/.test(s)) return 'when';
  return 'other';
}
function stemFits(stem, ans) {
  const core = coreOf(ans);
  if (stem === 'count' || stem === 'when') return hasNum(core);      // "how many…" -> a number
  if (stem === 'who') return !/[\d०-९]/.test(core);                    // "who…" -> a name, not a figure
  return true;
}
// true when one answer's words appear as a run inside the other's ("Red" / "Red giant")
function tokensOverlap(a, b) {
  const [s, l] = a.length <= b.length ? [a, b] : [b, a];
  if (!s.length) return false;
  for (let i = 0; i + s.length <= l.length; i++) {
    let ok = true;
    for (let j = 0; j < s.length; j++) if (l[i + j] !== s[j]) { ok = false; break; }
    if (ok) return true;
  }
  return false;
}

function buildMcq(question, allQuestions) {
  // Explicit options override
  if (Array.isArray(question.options) && question.options.length >= 2) {
    let opts = question.options.map(o => String(o).trim()).filter(o => o.length > 0);
    if (opts.length > 4) opts = opts.slice(0, 4);
    let idx;
    if (typeof question.answerIndex === 'number' &&
        question.answerIndex >= 0 && question.answerIndex < opts.length) {
      idx = question.answerIndex;
    } else {
      idx = opts.findIndex(o => o.toLowerCase() === String(question.answer).toLowerCase().trim());
    }
    if (idx < 0) {
      if (opts.length >= 4) opts = opts.slice(0, 3);
      opts.push(String(question.answer).trim());
      idx = opts.length - 1;
    }
    const correct = opts[idx];
    shuffleInPlace(opts);
    return { options: opts, correctIndex: opts.indexOf(correct) };
  }

  const correct = String(question.answer).trim();
  const correctNorm = correct.toLowerCase();
  const qNorm = String(question.question).toLowerCase();

  const stem = stemType(question.question);
  const useStem = stem !== 'other' && stemFits(stem, correct);   // only enforce when the right answer itself fits
  const correctTokens = tokensOf(correct);
  const correctUnit = unitOf(correct);

  // Candidates = other questions' answers, ranked by how well they imitate the right answer:
  // similar length, same unit (days/years/km...), same category. A little randomness keeps quizzes varied.
  const rank = strict => {
    const seenKeys = new Set([normKey(correct)]);
    const cands = [];
    for (const other of allQuestions) {
      if (!other || other.id === question.id) continue;
      const ans = String(other.answer || '').trim();
      if (!ans) continue;
      const low = ans.toLowerCase();
      if (low === correctNorm) continue;
      if (low.length >= 4 && qNorm.includes(low)) continue;          // answer given away in the question
      if (!shapeCompatible(correct, ans)) continue;
      if (strict && !stemFits(stem, ans)) continue;
      if (tokensOverlap(correctTokens, tokensOf(ans))) continue;      // "Red" vs "Red giant"
      const k = normKey(ans);
      if (seenKeys.has(k)) continue;
      seenKeys.add(k);
      let score = Math.abs(Math.log((ans.length + 4) / (correct.length + 4)));
      if (correctUnit && unitOf(ans) !== correctUnit) score += 1.5;
      if (other.category !== question.category) score += 0.6;
      cands.push({ ans, score: score + Math.random() * 0.4 });
    }
    return cands.sort((x, y) => x.score - y.score).map(c => c.ans);
  };

  let pool = rank(useStem);
  if (pool.length < 3) pool = rank(false);
  let distractors = pool.slice(0, 3);

  // Numeric fallback if still short
  if (distractors.length < 3) {
    const extra = numericDistractors(correct)
      .filter(d => !distractors.some(x => x.toLowerCase() === d.toLowerCase()));
    distractors.push(...extra.slice(0, 3 - distractors.length));
  }

  if (distractors.length < 3) return null;

  const options = shuffleInPlace([correct, ...distractors]);
  return { options, correctIndex: options.indexOf(correct) };
}
