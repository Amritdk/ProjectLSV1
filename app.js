// ═════════════════════════════════════════════════════════════════════
// CONFIG
// ═════════════════════════════════════════════════════════════════════
const CONFIG = {
  USE_CACHE: true,
  GITHUB: {
    owner:  'Amritdk',
    repo:   'ProjectLSV1',
    branch: 'main',
    path:   'data'
  },
  DATASET_META: {
    'nepal_economy':   { icon: '💰', label: 'नेपालको अर्थतन्त्र', color: '#e0b545' },
    'nepal_geography': { icon: '🏔️', label: 'नेपालको भूगोल',      color: '#8dbf6b' },
    'universe':        { icon: '🌌', label: 'ब्रह्माण्ड',          color: '#b28fd9' },
    'world_geography': { icon: '🌍', label: 'विश्व भूगोल',         color: '#7db5c7' },
    'world_history':   { icon: '🏛️', label: 'विश्व इतिहास',       color: '#d47552' },

    'current_affairs_questions_nasu':        { icon: '📰', label: 'समसामयिक घटना (NASU)',         color: '#5b9bd5' },
    'ecosystem_environment_questions_nasu':  { icon: '🌱', label: 'पारिस्थितिकी र वातावरण (NASU)', color: '#5fa77a' },
    'nepal_constitution':                    { icon: '📜', label: 'नेपालको संविधान',                color: '#c9a961' },
    'nepal_geography_questions_nasu':        { icon: '🗺️', label: 'नेपालको भूगोल (NASU)',           color: '#6ba8a0' },
    'society_culture_nepal_questions_nasu':  { icon: '🎭', label: 'समाज र संस्कृति (NASU)',         color: '#c47fa1' }
  }
};

// ═════════════════════════════════════════════════════════════════════
// ENCRYPTION — AES-GCM + PBKDF2-SHA256
// ═════════════════════════════════════════════════════════════════════
const ENC_FMT = 'loksewa-enc-v1';
const SESSION_PWD_KEY = 'loksewa_session_pwd';
let sessionPassword = null;
const derivedKeyCache = new Map();
let passwordPromptCancelled = false;

function loadSessionPassword() {
  try { sessionPassword = sessionStorage.getItem(SESSION_PWD_KEY) || null; } catch (e) {}
}
function saveSessionPassword(pwd) {
  sessionPassword = pwd;
  try { sessionStorage.setItem(SESSION_PWD_KEY, pwd); } catch (e) {}
}
function clearSessionPassword() {
  sessionPassword = null;
  derivedKeyCache.clear();
  try { sessionStorage.removeItem(SESSION_PWD_KEY); } catch (e) {}
}
function isEncrypted(raw) {
  return raw && typeof raw === 'object' && !Array.isArray(raw) &&
         raw.fmt === ENC_FMT && typeof raw.data === 'string';
}
function base64ToBytes(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}
async function deriveKey(password, saltB64, iterations) {
  const cacheKey = saltB64 + '|' + iterations;
  if (derivedKeyCache.has(cacheKey)) return derivedKeyCache.get(cacheKey);
  const enc = new TextEncoder();
  const salt = base64ToBytes(saltB64);
  const baseKey = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    baseKey, { name: 'AES-GCM', length: 256 }, false, ['decrypt']
  );
  derivedKeyCache.set(cacheKey, key);
  return key;
}
async function decryptPayload(payload, password) {
  if (!crypto || !crypto.subtle) throw new Error('Web Crypto उपलब्ध छैन — HTTPS आवश्यक');
  if (payload.alg !== 'AES-GCM') throw new Error('असमर्थित एल्गोरिदम: ' + payload.alg);
  if (payload.kdf !== 'PBKDF2-SHA256') throw new Error('असमर्थित KDF: ' + payload.kdf);
  const iterations = parseInt(payload.iter, 10) || 200000;
  const key = await deriveKey(password, payload.salt, iterations);
  const iv = base64ToBytes(payload.iv);
  const data = base64ToBytes(payload.data);
  let plain;
  try {
    plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, data);
  } catch (e) { throw new Error('गलत पासवर्ड'); }
  return JSON.parse(new TextDecoder().decode(plain));
}
function promptPassword(fileLabel, isRetry) {
  return new Promise((resolve, reject) => {
    const m = $('passwordModal');
    const input = $('passwordInput');
    const errEl = $('passwordError');
    const labelEl = $('passwordFileLabel');
    const okBtn = $('passwordOk');
    const cancel = $('passwordCancel');
    if (!m || !input || !okBtn) {
      const pwd = window.prompt((isRetry ? 'गलत पासवर्ड — ' : '') + 'पासवर्ड:');
      if (pwd) resolve(pwd); else reject(new Error('रद्द'));
      return;
    }
    input.value = '';
    errEl.style.display = 'none';
    errEl.textContent = '';
    if (isRetry) { errEl.textContent = 'गलत पासवर्ड — फेरि प्रयास गर्नुहोस्'; errEl.style.display = 'block'; }
    if (labelEl) labelEl.textContent = fileLabel ? 'फाइल: ' + fileLabel : '';
    m.classList.add('open');
    setTimeout(() => input.focus(), 50);
    let settled = false;
    function cleanup() {
      if (settled) return;
      settled = true;
      m.classList.remove('open');
      okBtn.onclick = null; cancel.onclick = null; input.onkeydown = null;
    }
    okBtn.onclick = () => {
      const pwd = input.value;
      if (!pwd) { errEl.textContent = 'कृपया पासवर्ड हाल्नुहोस्'; errEl.style.display = 'block'; return; }
      cleanup(); resolve(pwd);
    };
    cancel.onclick = () => { cleanup(); reject(new Error('रद्द')); };
    input.onkeydown = e => {
      if (e.key === 'Enter') { e.preventDefault(); okBtn.click(); }
      if (e.key === 'Escape') { e.preventDefault(); cancel.click(); }
    };
  });
}
async function decryptPayloadWithPrompt(raw, fileLabel) {
  if (sessionPassword) {
    try { return await decryptPayload(raw, sessionPassword); }
    catch (e) { if (e.message !== 'गलत पासवर्ड') throw e; clearSessionPassword(); }
  }
  let lastErr = null;
  for (let attempt = 0; attempt < 3; attempt++) {
    let pwd;
    try { pwd = await promptPassword(fileLabel, attempt > 0); }
    catch (e) { passwordPromptCancelled = true; throw e; }
    try {
      const result = await decryptPayload(raw, pwd);
      saveSessionPassword(pwd);
      return result;
    } catch (e) {
      lastErr = e;
      if (e.message !== 'गलत पासवर्ड') throw e;
    }
  }
  throw lastErr || new Error('पासवर्ड डिक्रिप्ट गर्न सकिएन');
}

// =====================================================================
// App state
// =====================================================================
let DATASETS = [];
let datasetStatus = [];
let SOURCE_ERRORS = [];
let SOURCE_USED = null;
let SOURCE_SUBFOLDERS = [];

const USER_KEY = 'loksewa_custom_questions';
const CACHE_PREFIX = 'loksewa_cache_';
const BOOKMARK_KEY = 'loksewa_bookmarks';
const SORT_KEY = 'loksewa_sort_mode_v2';
const PAGE_SIZE_KEY = 'loksewa_page_size';
const STATS_KEY = 'loksewa_question_stats';
const DAILY_KEY = 'loksewa_daily';
const QUICKFIRE_KEY = 'loksewa_quickfire_best';
const DAILY_10_KEY = 'loksewa_daily_10';
const LAST_DATASET_KEY = 'loksewa_last_dataset';
const DAILY_GOAL = 20;
const DEFAULT_CAT = 'General';
const DATA_CACHE = 'loksewa-data-v1';
const MANIFEST_TTL = 0;

function cacheSet(name, value) {
  if (!CONFIG.USE_CACHE) return;
  try { localStorage.setItem(CACHE_PREFIX + name, JSON.stringify(value)); } catch (e) {}
}
function cacheGet(name) {
  if (!CONFIG.USE_CACHE) return null;
  try { return JSON.parse(localStorage.getItem(CACHE_PREFIX + name)); } catch (e) { return null; }
}

// ═══ GitHub ═══
function githubTarget() {
  const g = CONFIG.GITHUB || {};
  if (g.owner && g.repo) return { owner: g.owner, repo: g.repo, branch: g.branch || '', path: g.path || 'data' };
  const host = location.hostname || '';
  if (/\.github\.io$/i.test(host)) {
    const seg = (location.pathname || '').split('/').filter(Boolean)[0];
    const repo = seg && !/\.html?$/i.test(seg) ? seg : host;
    return { owner: host.split('.')[0], repo, branch: g.branch || '', path: g.path || 'data' };
  }
  return null;
}
function datasetFromName(name, i, used) {
  const base = name.replace(/\.json$/i, '');
  const meta = CONFIG.DATASET_META[base] || {};
  let key = meta.key || base.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'ds' + i;
  while (used.has(key)) key += '-' + i;
  used.add(key);
  return { key, label: meta.label || base.replace(/[_-]+/g, ' '), icon: meta.icon, color: meta.color };
}
async function listGithubFolder(t) {
  const url = `https://api.github.com/repos/${t.owner}/${t.repo}/contents/${t.path}` +
    (t.branch ? `?ref=${encodeURIComponent(t.branch)}` : '');
  const res = await fetch(url, { cache: 'no-store' });
  if (!res.ok) {
    const msg =
      res.status === 404 ? `repo "${t.owner}/${t.repo}/${t.path}" भेटिएन — repo सार्वजनिक छ? data/ फोल्डर छ?` :
      res.status === 403 ? 'GitHub API rate limit (६०/घण्टा) — एकघण्टापछि प्रयास गर्नुहोस्।' :
      'GitHub error ' + res.status;
    throw new Error(msg);
  }
  const items = await res.json();
  if (!Array.isArray(items)) throw new Error(`"${t.path}" फोल्डर होइन`);
  SOURCE_SUBFOLDERS = items.filter(f => f.type === 'dir').map(f => f.name);
  const used = new Set();
  const list = items
    .filter(f => f.type === 'file' && /\.json$/i.test(f.name) && !/^manifest\.json$/i.test(f.name) && f.download_url)
    .map((f, i) => ({ ...datasetFromName(f.name, i, used), url: f.download_url }));
  if (!list.length) throw new Error(`"${t.owner}/${t.repo}/${t.path}" मा कुनै .json भेटिएन`);
  return list;
}
async function loadManifest(force = false) {
  SOURCE_ERRORS = []; SOURCE_USED = null; SOURCE_SUBFOLDERS = [];
  const gh = githubTarget();
  if (!gh) { SOURCE_ERRORS.push({ source: 'github', error: 'URL बाट repo detect गर्न सकिएन' }); DATASETS = []; return; }
  let cached = null;
  try { const c = cacheGet('manifest'); cached = Array.isArray(c) ? { t: 0, list: c } : c; } catch (e) {}
  if (!force && cached && Array.isArray(cached.list) && cached.list.length && Date.now() - cached.t < MANIFEST_TTL) {
    DATASETS = cached.list; SOURCE_USED = 'cache'; return;
  }
  try {
    const list = await listGithubFolder(gh);
    DATASETS = list.map(d => ({ ...d, icon: d.icon || '📄', label: d.label || d.key }));
    SOURCE_USED = 'github';
    try { cacheSet('manifest', { t: Date.now(), list: DATASETS }); } catch (e) {}
  } catch (e) {
    SOURCE_ERRORS.push({ source: 'github', error: (e && e.message) || 'failed' });
    if (cached && Array.isArray(cached.list) && cached.list.length) { DATASETS = cached.list; SOURCE_USED = 'cache'; }
  }
}
async function fetchDatasetJson(url) {
  const canCache = CONFIG.USE_CACHE && typeof caches !== 'undefined';
  try {
    const res = await fetch(url, { cache: 'no-cache' });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    if (canCache) { try { (await caches.open(DATA_CACHE)).put(url, res.clone()); } catch (e) {} }
    return { raw: await res.json(), fromCache: false };
  } catch (err) {
    if (canCache) {
      try {
        const hit = await (await caches.open(DATA_CACHE)).match(url);
        if (hit) return { raw: await hit.json(), fromCache: true };
      } catch (e2) {}
    }
    throw err;
  }
}

// ═══ Data store ═══
let questionStats = {};
let dailyStats = { date: '', answered: 0, correct: 0 };
let quickfireBest = 0;
let daily10Ids = [];
let daily10Date = '';

function todayStr() {
  const d = new Date();
  const p = n => String(n).padStart(2, '0');
  return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate());
}
function loadProgress() {
  try { questionStats = JSON.parse(localStorage.getItem(STATS_KEY)) || {}; } catch (e) { questionStats = {}; }
  try {
    dailyStats = JSON.parse(localStorage.getItem(DAILY_KEY)) || { date: '', answered: 0, correct: 0 };
    if (dailyStats.date !== todayStr()) dailyStats = { date: todayStr(), answered: 0, correct: 0 };
  } catch (e) { dailyStats = { date: todayStr(), answered: 0, correct: 0 }; }
  try { quickfireBest = parseInt(localStorage.getItem(QUICKFIRE_KEY), 10) || 0; } catch (e) { quickfireBest = 0; }
  try {
    const d = JSON.parse(localStorage.getItem(DAILY_10_KEY)) || { date: '', ids: [] };
    if (d.date === todayStr()) { daily10Ids = d.ids; daily10Date = d.date; }
    else { daily10Ids = []; daily10Date = ''; }
  } catch (e) { daily10Ids = []; daily10Date = ''; }
}
function saveQuestionStats() { try { localStorage.setItem(STATS_KEY, JSON.stringify(questionStats)); } catch (e) {} }
function saveDailyStats() { try { localStorage.setItem(DAILY_KEY, JSON.stringify(dailyStats)); } catch (e) {} }
function saveQuickfireBest() { try { localStorage.setItem(QUICKFIRE_KEY, String(quickfireBest)); } catch (e) {} }
function saveDaily10() { try { localStorage.setItem(DAILY_10_KEY, JSON.stringify({ date: daily10Date, ids: daily10Ids })); } catch (e) {} }

function pulseEl(el) {
  if (!el) return;
  el.classList.remove('pulse');
  void el.offsetWidth;
  el.classList.add('pulse');
  setTimeout(() => el.classList.remove('pulse'), 500);
}
function updateStatsBar(pulseWhat) {
  const dailyEl = document.getElementById('statDaily');
  const dailyFill = document.getElementById('statDailyFill');
  const dailyItem = document.getElementById('statDailyItem');
  const accEl = document.getElementById('statAccuracy');
  const bmEl = document.getElementById('statBookmarks');
  const answered = dailyStats.answered;
  if (dailyEl) dailyEl.textContent = `${answered}/${DAILY_GOAL}`;
  if (dailyFill) dailyFill.style.width = Math.min(100, (answered / DAILY_GOAL) * 100) + '%';
  if (dailyItem) dailyItem.classList.toggle('goal-done', answered >= DAILY_GOAL);
  if (accEl) accEl.textContent = (answered > 0 ? Math.round((dailyStats.correct / answered) * 100) : 0) + '%';
  if (bmEl) bmEl.textContent = bookmarks.size;
  if (pulseWhat === 'daily') pulseEl(dailyEl);
  else if (pulseWhat === 'accuracy') pulseEl(accEl);
  else if (pulseWhat === 'bookmark') pulseEl(bmEl);
}
function recordAnswer(questionId, isCorrect) {
  if (dailyStats.date !== todayStr()) dailyStats = { date: todayStr(), answered: 0, correct: 0 };
  if (!questionStats[questionId]) questionStats[questionId] = { seen: 0, correct: 0, wrong: 0, lastSeen: 0 };
  if (isCorrect) { questionStats[questionId].correct++; dailyStats.correct++; }
  else questionStats[questionId].wrong++;
  questionStats[questionId].lastSeen = Date.now();
  dailyStats.answered++;
  if (!dailyStats.date) dailyStats.date = todayStr();
  saveQuestionStats(); saveDailyStats();
  updateStatsBar(isCorrect ? 'accuracy' : null);
  pulseEl(document.getElementById('statDaily'));
}
function markSeen(questionId) {
  if (!questionStats[questionId]) questionStats[questionId] = { seen: 0, correct: 0, wrong: 0, lastSeen: 0 };
  questionStats[questionId].seen++;
  questionStats[questionId].lastSeen = Date.now();
  saveQuestionStats();
}

// ═══ Drawer ═══
function openDrawer() {
  const d = $('datasetDrawer'), o = $('drawerOverlay');
  if (!d || !o) return;
  d.classList.add('open'); o.classList.add('open');
  d.setAttribute('aria-hidden', 'false');
}
function closeDrawer() {
  const d = $('datasetDrawer'), o = $('drawerOverlay');
  if (!d || !o) return;
  d.classList.remove('open'); o.classList.remove('open');
  d.setAttribute('aria-hidden', 'true');
}

// ═══ Cache modal ═══
function openCacheClearModal() {
  document.getElementById('cacheCountUser').textContent = userQuestions.length;
  document.getElementById('cacheCountBookmarks').textContent = bookmarks.size;
  const defaults = { user: true, bookmarks: true, data: true, progress: false, prefs: false };
  document.querySelectorAll('#cacheModal [data-cache]').forEach(cb => { cb.checked = !!defaults[cb.dataset.cache]; });
  document.getElementById('cacheModal').classList.add('open');
}
function closeCacheModal() { document.getElementById('cacheModal').classList.remove('open'); }
function clearSelectedCaches() {
  const selected = new Set();
  document.querySelectorAll('#cacheModal [data-cache]:checked').forEach(cb => selected.add(cb.dataset.cache));
  if (!selected.size) return showToast('कृपया कम्तीमा एक विकल्प छान्नुहोस्', true);
  if (selected.has('user') && userQuestions.length > 0) {
    if (!confirm(`${userQuestions.length} प्रश्न स्थायी रूपमा मेटिन्छन्। पक्का हो?`)) return;
  }
  if (selected.has('progress')) {
    if (!confirm('तपाईंका दैनिक stats, प्रश्न इतिहास सबै मेटिन्छन्। पक्का हो?')) return;
  }
  const cleared = [];
  if (selected.has('user')) { try { localStorage.removeItem(USER_KEY); cleared.push('प्रश्न'); } catch (e) {} }
  if (selected.has('bookmarks')) { try { localStorage.removeItem(BOOKMARK_KEY); cleared.push('बुकमार्क'); } catch (e) {} }
  if (selected.has('data')) {
    clearSessionPassword();
    try { if (typeof caches !== 'undefined') caches.delete(DATA_CACHE); } catch (e) {}
    try { Object.keys(localStorage).filter(k => k.startsWith(CACHE_PREFIX)).forEach(k => localStorage.removeItem(k)); cleared.push('डेटा cache'); } catch (e) {}
  }
  if (selected.has('progress')) {
    try {
      localStorage.removeItem(STATS_KEY); localStorage.removeItem(DAILY_KEY);
      localStorage.removeItem(QUICKFIRE_KEY); localStorage.removeItem(DAILY_10_KEY);
      cleared.push('Progress');
    } catch (e) {}
  }
  if (selected.has('prefs')) {
    try {
      localStorage.removeItem(SORT_KEY); localStorage.removeItem(PAGE_SIZE_KEY);
      localStorage.removeItem(LAST_DATASET_KEY); cleared.push('Preferences');
    } catch (e) {}
  }
  closeCacheModal();
  showToast(`✅ ${cleared.join(', ')} सफा भयो — reload हुँदैछ…`, false, 'success');
  setTimeout(() => location.reload(), 900);
}
function hardResetAll() {
  if (!confirm('⚠️ सबै localStorage डेटा मेटिन्छ। फिर्ता हुँदैन। अगाडि बढ्ने?')) return;
  clearSessionPassword();
  try { if (typeof caches !== 'undefined') caches.delete(DATA_CACHE); } catch (e) {}
  try { Object.keys(localStorage).forEach(k => localStorage.removeItem(k)); } catch (e) {}
  closeCacheModal();
  showToast('⚠️ सबै reset भयो — reload हुँदैछ…');
  setTimeout(() => location.reload(), 900);
}

// ========== State ==========
let fileQuestions = [];
let userQuestions = [];
let allQuestions = [];        // ← DEDUPED
let activeSource = 'all';
let activeCategory = 'all';
let quizMode = false;
let quizSubMode = 'normal';
let quizQuestions = [];
let quizIndex = 0;
let quizAnswers = new Map();
let quizSessionSeen = new Set();
let quickfireScore = 0;
let quickfireTimer = null;
let quickfireRemaining = 15;

// ========== DOM ==========
const $ = id => document.getElementById(id);
const searchInput = $('searchInput'), clearSearch = $('clearSearch');
const datasetSelect = $('datasetSelect'), filtersContainer = $('filters');
const listContainer = $('list'), emptyContainer = $('empty');
const totalCountEl = $('totalCount'), shownCountEl = $('shownCount');
const modal = $('modal'), modalTitle = $('modalTitle');
const qInput = $('qInput'), aInput = $('aInput'), catInput = $('catInput'), toastEl = $('toast');

// ========== Helpers ==========
const str = v => (v === undefined || v === null) ? '' : String(v);
const dsOf = key => DATASETS.find(d => d.key === key);

function escapeHtml(v) {
  return str(v).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#039;');
}
function hashText(s) {
  let h = 0x811c9dc5;
  for (const ch of String(s)) { h ^= ch.codePointAt(0); h = Math.imul(h, 0x01000193); }
  return (h >>> 0).toString(36);
}
function normalizeForDupe(s) {
  return String(s || '')
    .toLowerCase().trim()
    .replace(/[\u200B-\u200D\uFEFF]/g, '')
    .replace(/\s+/g, ' ')
    .replace(/[?!।.,;:…"'“”‘’()\[\]{}]+$/g, '')
    .replace(/\s+/g, ' ');
}
function normalize(item, sourceFile, fallbackId, custom) {
  const question = str(item.question ?? item.q ?? item['प्रश्न']).trim();
  const answer = str(item.answer ?? item.a ?? item['उत्तर']).trim();
  if (!question || !answer) return null;
  return {
    id: custom ? fallbackId
      : item.id != null && str(item.id) ? `${sourceFile}_${str(item.id)}`
      : `${sourceFile}_h${hashText(question.toLowerCase().replace(/\s+/g, ' '))}`,
    legacyId: custom ? undefined : `${sourceFile}_${str(item.id) || fallbackId}`,
    question, answer,
    category: str(item.category ?? item.cat ?? item['श्रेणी']).trim() || DEFAULT_CAT,
    sourceFile, custom: !!custom,
    options: Array.isArray(item.options) ? item.options : undefined,
    answerIndex: typeof item.answerIndex === 'number' ? item.answerIndex : undefined,
    dupeKey: normalizeForDupe(question),
    answerKey: normalizeForDupe(answer)
  };
}
function showToast(message, isError = false, variant = null) {
  toastEl.textContent = message;
  toastEl.className = 'toast show' + (isError ? ' error' : variant ? ' ' + variant : '');
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => { toastEl.className = 'toast'; }, 2200);
}

// ═══ Quiz helpers ═══
function shuffleInPlace(arr) {
  for (let i = arr.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}
function buildMcq(q, pool) {
  if (Array.isArray(q.options) && q.options.length >= 2) {
    let idx = (typeof q.answerIndex === 'number' && q.answerIndex >= 0 && q.answerIndex < q.options.length) ? q.answerIndex : -1;
    if (idx === -1) idx = q.options.findIndex(o => String(o).trim() === q.answer.trim());
    if (idx !== -1) return { options: [...q.options], correctIndex: idx };
  }
  const seen = new Set([q.answer]);
  const candidates = shuffleInPlace(pool.filter(x => x.id !== q.id && x.answer && !seen.has(x.answer)));
  const distractors = [];
  for (const c of candidates) {
    if (seen.has(c.answer)) continue;
    seen.add(c.answer);
    distractors.push(c.answer);
    if (distractors.length >= 3) break;
  }
  if (!distractors.length) return null;
  const options = shuffleInPlace([q.answer, ...distractors]);
  return { options, correctIndex: options.indexOf(q.answer) };
}

// ========== Sort ==========
let sortMode = 'random';
let shuffleOrder = null;
try { sortMode = localStorage.getItem(SORT_KEY) || 'random'; } catch (e) {}
function syncSortUI() { const sel = $('sortSelect'); if (sel) sel.value = sortMode; }
function sortQuestions(list) {
  const arr = [...list];
  switch (sortMode) {
    case 'az': return arr.sort((a, b) => a.question.localeCompare(b.question, 'ne'));
    case 'za': return arr.sort((a, b) => b.question.localeCompare(a.question, 'ne'));
    case 'category': return arr.sort((a, b) => a.category.localeCompare(b.category, 'ne') || a.question.localeCompare(b.question, 'ne'));
    case 'random': {
      if (!shuffleOrder) {
        shuffleOrder = allQuestions.map(q => q.id);
        for (let i = shuffleOrder.length - 1; i > 0; i--) {
          const j = Math.floor(Math.random() * (i + 1));
          [shuffleOrder[i], shuffleOrder[j]] = [shuffleOrder[j], shuffleOrder[i]];
        }
      }
      const idx = new Map(shuffleOrder.map((id, i) => [id, i]));
      return arr.sort((a, b) => (idx.has(a.id) ? idx.get(a.id) : Number.MAX_SAFE_INTEGER) - (idx.has(b.id) ? idx.get(b.id) : Number.MAX_SAFE_INTEGER));
    }
    default: return arr.sort((a, b) => (b.custom ? 1 : 0) - (a.custom ? 1 : 0));
  }
}

// ========== Bookmarks ==========
let bookmarks = new Set();
let showBookmarksOnly = false;
function loadBookmarks() { try { bookmarks = new Set(JSON.parse(localStorage.getItem(BOOKMARK_KEY)) || []); } catch (e) { bookmarks = new Set(); } }
function saveBookmarks() { try { localStorage.setItem(BOOKMARK_KEY, JSON.stringify([...bookmarks])); } catch (e) {} }
function toggleBookmark(id) {
  const was = bookmarks.has(id);
  if (was) bookmarks.delete(id); else bookmarks.add(id);
  saveBookmarks();
  updateStatsBar('bookmark');
  if (!was) showToast('⭐ बुकमार्क भयो', false, 'success');
  renderList();
}

// ========== Duplicate detection (deduped at source) ==========
let duplicateMap = new Map();     // dupeKey -> { variants, winner, conflict }
let mergedCount = 0;
let mergedByFile = new Map();     // sourceFile -> # merged away
let showDuplicatesOnly = false;

function scoreQuestion(q) {
  let s = 0;
  if (q.custom) s += 1000;                                         // user questions always win
  if (q.options && q.options.length >= 2) s += 100;                 // real options are better
  if (typeof q.answerIndex === 'number') s += 10;
  s += Math.min((q.answer || '').length, 90) / 100;                 // slight preference for longer answers
  return s;
}

function rebuildAll() {
  const combined = [...userQuestions, ...fileQuestions];
  const buckets = new Map();
  for (const q of combined) {
    const k = q.dupeKey || ('__id__' + q.id);
    if (!buckets.has(k)) buckets.set(k, []);
    buckets.get(k).push(q);
  }

  allQuestions = [];
  duplicateMap = new Map();
  mergedCount = 0;
  mergedByFile = new Map();

  for (const [dupeKey, variants] of buckets) {
    if (variants.length === 1) { allQuestions.push(variants[0]); continue; }

    let winner = variants[0], best = scoreQuestion(winner);
    for (const v of variants.slice(1)) {
      const s = scoreQuestion(v);
      if (s > best) { winner = v; best = s; }
    }
    allQuestions.push(winner);

    const answers = new Set(variants.map(v => v.answerKey));
    const conflict = answers.size > 1;
    duplicateMap.set(dupeKey, { variants, winner, conflict });
    mergedCount += variants.length - 1;

    for (const v of variants) {
      if (v.id === winner.id) continue;
      mergedByFile.set(v.sourceFile, (mergedByFile.get(v.sourceFile) || 0) + 1);
    }
  }

  // Migrate stats + bookmarks from merged-away (losing) duplicates to the winner
  let statsChanged = false, bmChanged = false;
  for (const info of duplicateMap.values()) {
    const winnerId = info.winner.id;
    const merged = { ...(questionStats[winnerId] || { seen: 0, correct: 0, wrong: 0, lastSeen: 0 }) };
    let hasLoserStats = false;
    for (const loser of info.variants) {
      if (loser.id === winnerId) continue;
      const ls = questionStats[loser.id];
      if (ls) {
        merged.seen = Math.max(merged.seen, ls.seen);
        merged.correct += ls.correct;
        merged.wrong += ls.wrong;
        merged.lastSeen = Math.max(merged.lastSeen || 0, ls.lastSeen || 0);
        delete questionStats[loser.id];
        hasLoserStats = true;
        statsChanged = true;
      }
      if (bookmarks.has(loser.id)) {
        bookmarks.delete(loser.id);
        bookmarks.add(winnerId);
        bmChanged = true;
      }
    }
    if (hasLoserStats) questionStats[winnerId] = merged;
  }
  if (statsChanged) saveQuestionStats();
  if (bmChanged) saveBookmarks();

  shuffleOrder = null;
  updateDupesButton();
}

function updateDupesButton() {
  const btn = $('dupesBtn');
  const count = $('dupesCount');
  if (!btn || !count) return;

  const conflictGroups = [...duplicateMap.values()].filter(d => d.conflict).length;
  const totalGroups = duplicateMap.size;

  count.textContent = totalGroups;
  btn.classList.toggle('zero', totalGroups === 0);
  btn.classList.toggle('has-conflict', conflictGroups > 0);

  if (conflictGroups > 0) {
    btn.title = `⚠️ ${conflictGroups} समूहमा उत्तर द्वन्द्व · ${mergedCount} दोहोरिएका प्रश्न मर्ज भए`;
  } else if (totalGroups > 0) {
    btn.title = `🔁 ${totalGroups} समूहमा ${mergedCount} दोहोरिएका प्रश्न मर्ज भए (एउटै उत्तर)`;
  } else {
    btn.title = 'कुनै दोहोरिएको प्रश्न छैन';
  }
}

function deleteUserQuestion(id) {
  const it = userQuestions.find(q => q.id === id);
  if (!it) return;
  if (!confirm(`यो प्रश्न मेट्ने?\n\n"${it.question}"\n\nयो फिर्ता हुँदैन।`)) return;
  userQuestions = userQuestions.filter(q => q.id !== id);
  saveUserQuestions();
  if (bookmarks.has(id)) { bookmarks.delete(id); saveBookmarks(); }
  if (questionStats[id]) { delete questionStats[id]; saveQuestionStats(); }
  daily10Ids = daily10Ids.filter(x => x !== id);
  saveDaily10();
  rebuildAll();
  renderFilters();
  renderList();
  renderDatasetStatus();
  updateStudyButtons();
  updateStatsBar('bookmark');
  showToast('🗑️ प्रश्न मेटियो');
}

// ========== Storage ==========
function loadUserQuestions() {
  try {
    const saved = JSON.parse(localStorage.getItem(USER_KEY)) || [];
    userQuestions = saved.map((it, i) => normalize(it, str(it.sourceFile) || 'user', str(it.id) || 'user_' + Date.now() + '_' + i, true)).filter(Boolean);
  } catch (e) { userQuestions = []; }
}
function saveUserQuestions() { try { localStorage.setItem(USER_KEY, JSON.stringify(userQuestions)); } catch (e) {} }
function migrateLegacyIds() {
  const current = new Set(fileQuestions.map(q => q.id));
  const map = new Map();
  fileQuestions.forEach(q => { if (q.legacyId && q.legacyId !== q.id && !map.has(q.legacyId)) map.set(q.legacyId, q.id); });
  let statsChanged = false, bmChanged = false, dailyChanged = false;
  for (const [oldId, newId] of map) {
    if (current.has(oldId)) continue;
    if (questionStats[oldId]) { if (!questionStats[newId]) questionStats[newId] = questionStats[oldId]; delete questionStats[oldId]; statsChanged = true; }
    if (bookmarks.has(oldId)) { bookmarks.delete(oldId); bookmarks.add(newId); bmChanged = true; }
  }
  daily10Ids = daily10Ids.map(id => (map.has(id) && !current.has(id)) ? (dailyChanged = true, map.get(id)) : id);
  if (statsChanged) saveQuestionStats();
  if (bmChanged) saveBookmarks();
  if (dailyChanged) saveDaily10();
}

// ========== Load JSON files (encryption-aware) ==========
async function loadDirectJsonFiles() {
  passwordPromptCancelled = false;
  datasetStatus = DATASETS.map(ds => ({ ...ds, count: 0, ok: null, pending: true }));
  renderDatasetStatus();

  const fetched = await Promise.all(DATASETS.map(async ds => {
    try {
      const { raw, fromCache } = await fetchDatasetJson(ds.url);
      return { ds, raw, fromCache, error: null };
    } catch (e) { return { ds, raw: null, fromCache: false, error: e }; }
  }));

  const allQs = [];
  for (const item of fetched) {
    const s = datasetStatus.find(x => x.key === item.ds.key);
    if (item.error) { if (s) { s.ok = false; s.error = (item.error && item.error.message) || 'failed'; s.pending = false; } continue; }

    let data = item.raw, encrypted = false;
    if (isEncrypted(item.raw)) {
      if (passwordPromptCancelled) { if (s) { s.ok = false; s.error = 'पासवर्ड रद्द गरियो'; s.pending = false; } continue; }
      encrypted = true;
      const fileName = (item.ds.url || '').split('/').pop() || item.ds.key;
      const label = item.ds.label ? `${fileName} (${item.ds.label})` : fileName;
      if (s) { s.pending = true; s.decrypting = true; }
      renderDatasetStatus();
      try { data = await decryptPayloadWithPrompt(item.raw, label); }
      catch (e) {
        if (s) { s.ok = false; s.error = (e && e.message) || 'decryption failed'; s.pending = false; s.decrypting = false; }
        renderDatasetStatus();
        continue;
      }
    }

    if (!Array.isArray(data)) { if (s) { s.ok = false; s.error = 'JSON array होइन'; s.pending = false; s.decrypting = false; } continue; }

    const qs = data.map((itm, i) => normalize(itm, item.ds.key, i, false)).filter(Boolean);
    const idCount = {};
    qs.forEach(q => { idCount[q.id] = (idCount[q.id] || 0) + 1; if (idCount[q.id] > 1) q.id += '-' + idCount[q.id]; });

    if (s) {
      s.ok = true; s.count = qs.length; s.pending = false;
      s.fromCache = item.fromCache; s.encrypted = encrypted; s.decrypting = false;
    }
    allQs.push(...qs);
  }

  fileQuestions = allQs;
  rebuildAll();
  migrateLegacyIds();
  rebuildAll();
  renderDatasetStatus();

  const okCount = datasetStatus.filter(s => s.ok).length;
  console.log(`[Loksewa] ${allQuestions.length} unique · ${fileQuestions.length} raw · ${mergedCount} merged · ${okCount}/${datasetStatus.length} files`);
  const failed = datasetStatus.filter(s => !s.ok && !s.pending);
  if (failed.length) console.warn('[Loksewa] Failed datasets:', failed.map(f => ({ key: f.key, error: f.error })));
  if (SOURCE_SUBFOLDERS.length) console.warn('[Loksewa] Subfolders ignored:', SOURCE_SUBFOLDERS);
  const conflictGroups = [...duplicateMap.values()].filter(d => d.conflict).length;
  if (conflictGroups > 0) console.warn(`[Loksewa] ${conflictGroups} groups have conflicting answers:`, [...duplicateMap.values()].filter(d => d.conflict).map(d => d.winner.question));

  if (datasetStatus.some(s => s.fromCache)) showToast('📴 Offline — सेभ गरिएका प्रश्न देखाइँदैछ');
}

// ========== Dataset drawer ==========
function renderDatasetStatus() {
  const body = $('datasetBody');
  const pillText = $('datasetPillText');
  const pill = $('datasetPill');
  if (!body || !pillText || !pill) return;

  const total = datasetStatus.length;
  const okCount = datasetStatus.filter(s => s.ok === true).length;
  const failCount = datasetStatus.filter(s => s.ok === false).length;
  const pendingCount = datasetStatus.filter(s => s.pending).length;
  const totalFileQs = datasetStatus.reduce((sum, s) => sum + (s.ok ? s.count : 0), 0);
  const userQs = userQuestions.length;
  const sourceLabel = { github: '🐙 GitHub', cache: '💾 cache' }[SOURCE_USED] || null;

  const conflictGroups = [...duplicateMap.values()].filter(d => d.conflict).length;
  const warnParts = [];
  SOURCE_ERRORS.forEach(e => warnParts.push(e.error));
  if (SOURCE_SUBFOLDERS.length) warnParts.push(`${SOURCE_SUBFOLDERS.length} subfolder(s) ignored — files must be in data/ root: ${SOURCE_SUBFOLDERS.join(', ')}`);
  if (conflictGroups > 0) warnParts.push(`⚠️ ${conflictGroups} समूहमा उत्तर द्वन्द्व — 🔁 बटनमा हेर्नुहोस्`);
  if (mergedCount > 0 && conflictGroups === 0) warnParts.push(`🔁 ${mergedCount} दोहोरिएका प्रश्न मर्ज भए`);

  const warningsHtml = warnParts.length
    ? `<div style="padding:8px 16px;font-size:11px;color:var(--warning);background:rgba(224,181,69,0.08);border-bottom:1px solid var(--border);line-height:1.55">
        ${warnParts.map(w => '⚠️ ' + escapeHtml(w)).join('<br>')}
      </div>`
    : '';

  if (total === 0) {
    pillText.textContent = userQs > 0 ? `0 · ${userQs}` : '0';
    pill.className = 'dataset-pill none';
    body.innerHTML = warningsHtml + (userQs > 0 ? `<div class="dataset-empty">ℹ️ ${userQs} प्रश्न localStorage बाट</div>` : '<div class="dataset-empty">कुनै फाइल भेटिएन</div>');
    return;
  }

  if (pendingCount > 0) { pillText.textContent = `… ${total - pendingCount}/${total}`; pill.className = 'dataset-pill partial'; }
  else if (failCount === total) { pillText.textContent = `0/${total}`; pill.className = 'dataset-pill none'; }
  else { pillText.textContent = `${okCount}/${total}`; pill.className = 'dataset-pill' + (failCount > 0 ? ' partial' : ''); }

  const sourceBadge = sourceLabel ? `<div style="padding:6px 16px;font-size:11px;color:var(--muted);border-bottom:1px solid var(--border)">स्रोत: ${sourceLabel}</div>` : '';
  const summary = `<div style="padding:8px 16px;font-size:11px;color:var(--muted);background:rgba(141,191,107,0.04);border-bottom:1px solid var(--border)">
    ${okCount}/${total} फाइल · ${totalFileQs} raw प्रश्न · ${allQuestions.length} unique
  </div>`;

  const rows = datasetStatus.map(s => {
    const fileName = s.file || s.url || s.key;
    const shortName = fileName.split('/').pop() || fileName;
    let cls = 'ok', countText, icon;
    if (s.pending) {
      cls = '';
      countText = s.decrypting ? '🔒 decrypting…' : '⏳';
      icon = s.decrypting ? '🔒' : '⏳';
    } else if (s.ok) {
      cls = 'ok';
      const merged = mergedByFile.get(s.key) || 0;
      countText = s.count + ' प्रश्न' + (merged ? ` · 🔁 ${merged}` : '') + (s.encrypted ? ' 🔓' : '');
      icon = s.icon || '📄';
    } else {
      cls = 'fail';
      countText = s.error || 'failed';
      icon = s.encrypted ? '🔒' : '❌';
    }
    return `
      <div class="dataset-row ${cls}">
        <span class="ds-icon">${icon}</span>
        <div class="ds-info">
          <div class="ds-label">${escapeHtml(s.label)}</div>
          <div class="ds-file">${escapeHtml(shortName)}</div>
        </div>
        <span class="ds-count">${escapeHtml(countText)}</span>
      </div>`;
  }).join('');

  const userRow = userQs > 0 ? `
    <div class="dataset-row ok" style="border-top:2px solid var(--border);opacity:.85">
      <span class="ds-icon">💾</span>
      <div class="ds-info">
        <div class="ds-label">तपाईंका प्रश्न</div>
        <div class="ds-file">localStorage (browser)</div>
      </div>
      <span class="ds-count">${userQs} प्रश्न</span>
    </div>` : '';

  body.innerHTML = warningsHtml + sourceBadge + summary + rows + userRow;
}

async function refreshDatasets() {
  showToast('रीफ्रेस गर्दै…');
  try {
    await loadManifest(true);
    buildDatasetSelect();
    await loadDirectJsonFiles();
    renderFilters();
    renderList();
    updateStudyButtons();
    if (DATASETS.length) showToast(`✅ ${DATASETS.length} फाइल · ${allQuestions.length} unique प्रश्न`, false, 'success');
    else showToast('कुनै फाइल भेटिएन', true);
  } catch (e) { showToast('रीफ्रेस त्रुटि: ' + ((e && e.message) || e), true); }
}

// ========== Browse UI ==========
function buildDatasetSelect() {
  datasetSelect.innerHTML = '<option value="all">📁 सबै डाटासेटहरू</option>' +
    DATASETS.map(d => `<option value="${d.key}">${escapeHtml(d.icon + ' ' + d.label)}</option>`).join('');
  if (activeSource !== 'all' && !DATASETS.some(d => d.key === activeSource)) activeSource = 'all';
  datasetSelect.value = activeSource;
}
function handleDatasetChange() {
  activeSource = datasetSelect.value;
  activeCategory = 'all';
  currentPage = 1;
  shuffleOrder = null;
  try { localStorage.setItem(LAST_DATASET_KEY, activeSource); } catch (e) {}
  renderFilters();
  renderList();
}
function renderFilters() {
  const catMap = new Map();
  allQuestions.forEach(it => {
    if (activeSource === 'all' || it.sourceFile === activeSource) {
      if (!catMap.has(it.category)) catMap.set(it.category, { total: 0, seen: 0 });
      const c = catMap.get(it.category);
      c.total++;
      if (questionStats[it.id] && questionStats[it.id].seen > 0) c.seen++;
    }
  });
  if (activeCategory !== 'all' && !catMap.has(activeCategory)) activeCategory = 'all';

  filtersContainer.innerHTML = '';
  const makeChip = (value, text, progress) => {
    const chip = document.createElement('button');
    chip.className = 'chip' + (activeCategory === value ? ' active' : '');
    chip.innerHTML = `${escapeHtml(text)}${progress ? `<span class="chip-progress">${progress}</span>` : ''}`;
    chip.onclick = () => {
      activeCategory = value;
      currentPage = 1;
      shuffleOrder = null;
      renderFilters();
      renderList();
      requestAnimationFrame(() => {
        const active = filtersContainer.querySelector('.chip.active');
        if (active) active.scrollIntoView({ behavior: 'smooth', block: 'nearest', inline: 'nearest' });
      });
    };
    filtersContainer.appendChild(chip);
  };
  makeChip('all', 'सबै');
  [...catMap.keys()].sort((x, y) => x.localeCompare(y, undefined, { numeric: true })).forEach(cat => {
    const s = catMap.get(cat);
    makeChip(cat, cat, s.seen > 0 ? `${s.seen}/${s.total}` : null);
  });
  requestAnimationFrame(updateFilterNav);
}

function updateFilterNav() {
  const filters = $('filters'), prev = $('filterPrev'), next = $('filterNext');
  if (!filters || !prev || !next) return;
  const hasOverflow = filters.scrollWidth > filters.clientWidth + 2;
  prev.classList.toggle('visible', hasOverflow);
  next.classList.toggle('visible', hasOverflow);
  prev.disabled = filters.scrollLeft <= 2;
  next.disabled = filters.scrollLeft >= filters.scrollWidth - filters.clientWidth - 2;
}

function buildModalCats() {
  catInput.innerHTML = DATASETS.map(d => {
    const cats = new Set([DEFAULT_CAT]);
    allQuestions.forEach(it => { if (it.sourceFile === d.key) cats.add(it.category); });
    return `<optgroup label="${escapeHtml(d.icon + ' ' + d.label)}">` +
      [...cats].map(c => `<option value="${escapeHtml(d.key + '::' + c)}">${escapeHtml(c)}</option>`).join('') +
      '</optgroup>';
  }).join('');
  if (!DATASETS.length) catInput.innerHTML = `<option value="user::${DEFAULT_CAT}">${DEFAULT_CAT}</option>`;
}

// ========== Pagination ==========
const PAGE_PRESETS = [10, 20, 50, 100];
let pageSize = loadPageSize();
let currentPage = 1;
let pageCount = 1;
function loadPageSize() { try { const v = parseInt(localStorage.getItem(PAGE_SIZE_KEY), 10); if (v === 0 || (v >= 1 && v <= 500)) return v; } catch (e) {} return 20; }
function savePageSize() { try { localStorage.setItem(PAGE_SIZE_KEY, String(pageSize)); } catch (e) {} }
function syncPageSizeUI() {
  const sel = $('pageSizeSelect'), cus = $('pageSizeCustom');
  if (!sel || !cus) return;
  sel.value = pageSize === 0 ? '0' : PAGE_PRESETS.includes(pageSize) ? String(pageSize) : 'custom';
  cus.style.display = sel.value === 'custom' ? 'inline-block' : 'none';
  if (sel.value === 'custom') cus.value = pageSize;
}
function afterPageSizeChange(syncUI) { currentPage = 1; savePageSize(); if (syncUI) syncPageSizeUI(); renderList(); }
function renderPager(total, pages, start, count) {
  pageCount = pages;
  const info = $('rangeInfo');
  if (info) info.textContent = total ? `${start + 1}–${start + count} / ${total}` : '';
  const first = currentPage <= 1 ? 'disabled' : '';
  const last = currentPage >= pages ? 'disabled' : '';
  const html = total && pages > 1
    ? `<button data-pg="first" ${first}>«</button><button data-pg="prev" ${first}>‹ अघिल्लो</button>` +
      `<span class="pg-info">पेज <input type="number" class="pg-input" min="1" max="${pages}" value="${currentPage}" data-pg-input> / ${pages}</span>` +
      `<button data-pg="next" ${last}>अर्को ›</button><button data-pg="last" ${last}>»</button>`
    : '';
  ['pagerTop', 'pagerBottom'].forEach(id => { const el = $(id); if (el) el.innerHTML = html; });
}
function scrollToToolbar() { const t = $('toolbar'); if (t && t.scrollIntoView) t.scrollIntoView({ behavior: 'smooth', block: 'start' }); }
function onPagerClick(e) {
  const b = e.target.closest ? e.target.closest('[data-pg]') : null;
  if (!b || b.disabled) return;
  const a = b.dataset.pg;
  if (a === 'first') currentPage = 1; else if (a === 'prev') currentPage--; else if (a === 'next') currentPage++; else if (a === 'last') currentPage = pageCount;
  renderList(); scrollToToolbar();
}
function onPagerChange(e) { if (!e.target.matches || !e.target.matches('[data-pg-input]')) return; const v = parseInt(e.target.value, 10); if (v) currentPage = v; renderList(); scrollToToolbar(); }
function setupPaging() {
  const sel = $('pageSizeSelect'), cus = $('pageSizeCustom');
  syncPageSizeUI();
  if (sel && cus) {
    sel.addEventListener('change', () => { pageSize = sel.value === 'custom' ? (parseInt(cus.value, 10) || 25) : parseInt(sel.value, 10); afterPageSizeChange(true); });
    cus.addEventListener('input', () => { const n = parseInt(cus.value, 10); if (n >= 1) { pageSize = Math.min(n, 500); afterPageSizeChange(false); } });
  }
  ['pagerTop', 'pagerBottom'].forEach(id => {
    const el = $(id);
    if (!el) return;
    el.addEventListener('click', onPagerClick);
    el.addEventListener('change', onPagerChange);
  });
}
function showSkeleton() {
  listContainer.innerHTML = '<div class="skeleton-card"></div><div class="skeleton-card"></div><div class="skeleton-card"></div>';
  emptyContainer.style.display = 'none';
  totalCountEl.textContent = '…';
  shownCountEl.textContent = '…';
  renderPager(0, 1, 0, 0);
}

function renderList() {
  if (quizMode) return;
  const query = searchInput.value.toLowerCase().trim();
  let filtered = allQuestions.filter(it =>
    (activeSource === 'all' || it.sourceFile === activeSource) &&
    (activeCategory === 'all' || it.category === activeCategory) &&
    (!showBookmarksOnly || bookmarks.has(it.id)) &&
    (!showDuplicatesOnly || (it.dupeKey && duplicateMap.has(it.dupeKey))) &&
    (!query || it.question.toLowerCase().includes(query) || it.answer.toLowerCase().includes(query) || it.category.toLowerCase().includes(query)));
  if (showDuplicatesOnly) {
    filtered.sort((a, b) => (a.dupeKey || '').localeCompare(b.dupeKey || '') || a.id.localeCompare(b.id));
  } else {
    filtered = sortQuestions(filtered);
  }
  totalCountEl.textContent = allQuestions.length;
  shownCountEl.textContent = filtered.length;
  listContainer.innerHTML = '';

  if (!filtered.length) {
    emptyContainer.style.display = 'block';
    let emptyMsg;
    if (showBookmarksOnly) emptyMsg = '⭐ अहिलेसम्म कुनै बुकमार्क छैन।<br><small>प्रश्नको ★ थिचेर बुकमार्क गर्नुहोस्।</small>';
    else if (showDuplicatesOnly) emptyMsg = '🎉 कुनै दोहोरिएको प्रश्न छैन!';
    else if (query) emptyMsg = `🔍 "${escapeHtml(query)}" को लागि कुनै प्रश्न भेटिएन।<br><small>अर्को शब्द वा ✕ थिच्नुहोस्।</small>`;
    else if (activeCategory !== 'all') emptyMsg = `📂 "${escapeHtml(activeCategory)}" श्रेणीमा कुनै प्रश्न छैन।<br><small>अर्को श्रेणी रोज्नुहोस्।</small>`;
    else if (activeSource !== 'all') {
      const lbl = (dsOf(activeSource) || {}).label || activeSource;
      emptyMsg = `📁 "${escapeHtml(lbl)}" dataset मा कुनै प्रश्न छैन।<br><small>अर्को dataset रोज्नुहोस्।</small>`;
    } else emptyMsg = 'कुनै प्रश्न भेटिएन।';
    emptyContainer.innerHTML = emptyMsg;
    renderPager(0, 1, 0, 0);
    return;
  }
  emptyContainer.style.display = 'none';

  const size = pageSize > 0 ? pageSize : filtered.length;
  const pages = Math.max(1, Math.ceil(filtered.length / size));
  currentPage = Math.min(Math.max(1, currentPage), pages);
  const start = (currentPage - 1) * size;
  const pageItems = filtered.slice(start, start + size);
  renderPager(filtered.length, pages, start, pageItems.length);

  pageItems.forEach(it => {
    const ds = dsOf(it.sourceFile);
    const isBm = bookmarks.has(it.id);
    const dupInfo = it.dupeKey ? duplicateMap.get(it.dupeKey) : null;
    const isMerged = !!dupInfo;
    const isConflict = !!(dupInfo && dupInfo.conflict);

    const card = document.createElement('div');
    card.className = 'card ' + (it.custom ? 'user-card ' : '') + (isConflict ? 'conflict-card ' : isMerged ? 'dupe-card ' : '');
    if (!it.custom && ds && ds.color && !isMerged) card.style.borderLeft = '4px solid ' + ds.color;

    let sourcesLine = '';
    if (isMerged) {
      const others = dupInfo.variants.filter(x => x.id !== it.id);
      if (isConflict) {
        const diffs = others
          .filter(x => x.answerKey !== it.answerKey)
          .map(x => {
            const d = dsOf(x.sourceFile);
            const lbl = d ? d.label : (x.custom ? 'तपाईंको' : x.sourceFile);
            return `"${escapeHtml(x.answer)}" <span style="color:var(--muted);font-size:10px">(${escapeHtml(lbl)})</span>`;
          });
        const uniqDiff = [...new Set(diffs)];
        sourcesLine = `<div class="dupe-sources conflict"><b>⚠️ अरू फाइलमा फरक उत्तर:</b> ${uniqDiff.join(' · ')}</div>`;
      } else {
        const tags = others.map(x => {
          const d = dsOf(x.sourceFile);
          const icon = d ? d.icon + ' ' : (x.custom ? '✍️ ' : '📄 ');
          const lbl = d ? d.label : (x.custom ? 'तपाईंको' : x.sourceFile);
          return icon + lbl;
        });
        const uniq = [...new Set(tags)];
        sourcesLine = `<div class="dupe-sources"><b>यो प्रश्न अरू पनि छ:</b> ${uniq.map(escapeHtml).join(' · ')}</div>`;
      }
    }

    const badgeHtml = isMerged
      ? `<span class="dupe-badge ${isConflict ? 'conflict' : ''}" title="${isConflict ? 'अलग-अलग उत्तरहरू छन्' : 'ठ्याक्कै दोहोरिएको'}">${isConflict ? '⚠️' : '🔁'} ×${dupInfo.variants.length}</span>`
      : '';

    card.innerHTML = `
      <div class="card-top">
        <div class="q">${escapeHtml(it.question)}</div>
        ${badgeHtml}
        <button class="bookmark-btn ${isBm ? 'active' : ''}" data-bm="1" aria-pressed="${isBm}" aria-label="बुकमार्क">${isBm ? '★' : '☆'}</button>
      </div>
      <div class="a">${escapeHtml(it.answer)}</div>
      ${sourcesLine}
      <div class="meta">
        <div><span class="tag">${escapeHtml(it.category)}</span><span class="source-badge">${it.custom ? '✍️ ' : ''}${escapeHtml(ds ? ds.label : 'Custom')}</span></div>
        <div class="actions">
          ${it.custom ? '<button class="edit-btn" data-edit="1">✎ सम्पादन</button>' : ''}
          ${it.custom ? '<button class="delete-btn" data-del="1">🗑️</button>' : ''}
        </div>
      </div>`;
    card.querySelector('[data-bm]').onclick = () => toggleBookmark(it.id);
    const edit = card.querySelector('[data-edit]'); if (edit) edit.onclick = () => openEditModal(it.id);
    const del = card.querySelector('[data-del]'); if (del) del.onclick = () => deleteUserQuestion(it.id);
    listContainer.appendChild(card);
  });
}

// ========== Add / edit ==========
let editingId = null;
function openAddModal() {
  editingId = null; buildModalCats();
  modalTitle.textContent = 'नयाँ प्रश्न थप्नुहोस्';
  qInput.value = ''; aInput.value = '';
  const dsKey = activeSource !== 'all' ? activeSource : (DATASETS[0] ? DATASETS[0].key : 'user');
  const want = dsKey + '::' + (activeCategory !== 'all' ? activeCategory : DEFAULT_CAT);
  const opts = [...catInput.options];
  const pick = opts.find(o => o.value === want) || opts.find(o => o.value.startsWith(dsKey + '::'));
  if (pick) catInput.value = pick.value;
  modal.classList.add('open');
  setTimeout(() => qInput.focus(), 50);
}
function openEditModal(id) {
  const it = userQuestions.find(q => q.id === id);
  if (!it) return;
  editingId = id; buildModalCats();
  modalTitle.textContent = 'प्रश्न सम्पादन गर्नुहोस्';
  qInput.value = it.question; aInput.value = it.answer;
  const want = it.sourceFile + '::' + it.category;
  const opts = [...catInput.options];
  const pick = opts.find(o => o.value === want) || opts.find(o => o.value.startsWith(it.sourceFile + '::'));
  if (pick) catInput.value = pick.value;
  modal.classList.add('open');
  setTimeout(() => { qInput.focus(); qInput.select(); }, 50);
}
function closeModal() { modal.classList.remove('open'); editingId = null; }
function saveItem() {
  const q = qInput.value.trim(), a = aInput.value.trim();
  if (!q || !a) return showToast('कृपया प्रश्न र उत्तर दुवै भर्नुहोस्!', true);
  const [sourceFile, ...rest] = catInput.value.split('::');
  const category = rest.join('::') || DEFAULT_CAT;
  const dup = allQuestions.find(it => it.id !== editingId && it.question.toLowerCase().trim() === q.toLowerCase().trim());
  if (dup) {
    const msg = editingId
      ? `अर्को प्रश्न सँग मिल्ने देखियो:\n"${dup.question}"\n\nफेरि पनि सुरक्षित गर्ने?`
      : `यो प्रश्न पहिले नै छ:\n"${dup.question}"\n\nफेरि पनि थप्ने?`;
    if (!confirm(msg)) return;
  }
  const wasEditing = !!editingId;
  if (wasEditing) {
    const i = userQuestions.findIndex(it => it.id === editingId);
    if (i > -1) userQuestions[i] = { ...userQuestions[i], question: q, answer: a, category, sourceFile };
  } else {
    userQuestions.unshift({ id: 'user_' + Date.now(), question: q, answer: a, category, sourceFile, custom: true });
  }
  saveUserQuestions(); rebuildAll(); closeModal(); renderFilters(); renderList();
  renderDatasetStatus(); updateStudyButtons();
  showToast(wasEditing ? 'प्रश्न अपडेट भयो!' : 'सफलतापूर्वक थपियो!', false, 'success');
}

// ========== Export / import ==========
function exportData() {
  if (!userQuestions.length) return showToast('निर्यात गर्नका लागि कुनै थपिएको प्रश्न छैन!', true);
  const out = userQuestions.map(({ question, answer, category, sourceFile }) => ({ q: question, a: answer, cat: category, dataset: sourceFile }));
  const blob = new Blob([JSON.stringify(out, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url; link.download = 'loksewa_custom_questions.json';
  document.body.appendChild(link); link.click(); link.remove();
  URL.revokeObjectURL(url);
  showToast('JSON फाइल डाउनलोड गरियो!');
}
function importData(event) {
  const file = event.target.files[0]; if (!file) return;
  const reader = new FileReader();
  reader.onload = e => {
    try {
      const imported = JSON.parse(e.target.result);
      if (!Array.isArray(imported)) return showToast('अमान्य JSON ढाँचा!', true);
      const seen = new Set(allQuestions.map(x => x.dupeKey));
      let added = 0;
      imported.forEach((it, i) => {
        const key = str(it.dataset ?? it.sourceFile);
        const target = dsOf(key) ? key : (activeSource !== 'all' ? activeSource : (DATASETS[0] ? DATASETS[0].key : 'user'));
        const n = normalize(it, target, 'user_' + Date.now() + '_' + i, true);
        if (!n || seen.has(n.dupeKey)) return;
        seen.add(n.dupeKey);
        userQuestions.push(n); added++;
      });
      saveUserQuestions(); rebuildAll(); renderFilters(); renderList();
      renderDatasetStatus(); updateStudyButtons();
      showToast(`${added} नयाँ प्रश्न इम्पोर्ट गरियो!`, false, 'success');
    } catch (err) { showToast('फाइल पढ्न सकिएन!', true); }
  };
  reader.readAsText(file);
  event.target.value = '';
}

// ========== QUIZ ==========
function updateModeUI() {
  document.body.classList.toggle('quiz-mode', quizMode);
  document.querySelectorAll('.mode-tab').forEach(tab => {
    tab.classList.toggle('active', (tab.dataset.mode === 'quiz') === quizMode);
  });
  [searchInput, clearSearch, datasetSelect, $('sortSelect'), $('pageSizeSelect'), $('pageSizeCustom'), $('bookmarkFilter')].forEach(el => {
    if (el) el.disabled = quizMode;
  });
}
function buildQuizPool() {
  const query = searchInput.value.toLowerCase().trim();
  return allQuestions.filter(it =>
    (activeSource === 'all' || it.sourceFile === activeSource) &&
    (activeCategory === 'all' || it.category === activeCategory) &&
    (!showBookmarksOnly || bookmarks.has(it.id)) &&
    (!query || it.question.toLowerCase().includes(query) || it.answer.toLowerCase().includes(query) || it.category.toLowerCase().includes(query)));
}
function getOrCreateDaily10() {
  if (daily10Date === todayStr() && daily10Ids.length === 10) {
    return allQuestions.filter(q => daily10Ids.includes(q.id));
  }
  const shuffled = shuffleInPlace([...allQuestions]);
  const selected = shuffled.slice(0, 10);
  daily10Ids = selected.map(q => q.id);
  daily10Date = todayStr();
  saveDaily10();
  return selected;
}
function getWeakQuestions() {
  const weakIds = Object.keys(questionStats).filter(id =>
    questionStats[id].wrong >= 2 && questionStats[id].wrong > questionStats[id].correct && allQuestions.some(q => q.id === id)
  );
  return allQuestions.filter(q => weakIds.includes(q.id));
}
function startQuiz(subMode = 'normal') {
  cancelAdvance();
  quizSubMode = subMode;
  let pool;
  if (subMode === 'daily10') pool = getOrCreateDaily10();
  else if (subMode === 'weak') pool = getWeakQuestions();
  else if (subMode === 'quickfire') pool = shuffleInPlace([...allQuestions]).slice(0, 10);
  else pool = buildQuizPool();

  if (!pool.length) {
    if (subMode === 'weak') showToast('🎉 कुनै कमजोर प्रश्न छैन!', false, 'success');
    else showToast('प्रश्न भेटिएन', true);
    quizMode = false; updateModeUI();
    return;
  }
  if (subMode !== 'quickfire') shuffleInPlace(pool);
  const built = [];
  const maxCount = subMode === 'quickfire' ? 5 : subMode === 'daily10' ? 10 : 20;
  for (const q of pool) {
    const mcq = buildMcq(q, allQuestions);
    if (mcq) built.push({ question: q, mcq });
    if (built.length >= maxCount) break;
  }
  if (!built.length) { showToast('पर्याप्त प्रश्न भेटिएन', true); quizMode = false; updateModeUI(); return; }
  quizMode = true;
  quizQuestions = built;
  quizIndex = 0;
  quizAnswers = new Map();
  quizSessionSeen = new Set();
  quickfireScore = 0;
  updateModeUI();
  renderQuiz();
}

let advanceTimer = null;
function scheduleAdvance(ms) {
  clearTimeout(advanceTimer);
  advanceTimer = setTimeout(() => { advanceTimer = null; quizIndex++; renderQuiz(); }, ms);
}
function cancelAdvance() { clearTimeout(advanceTimer); advanceTimer = null; }
function stopQuickfireTimer() { if (quickfireTimer) { clearInterval(quickfireTimer); quickfireTimer = null; } }
function startQuickfireTimer() {
  stopQuickfireTimer();
  quickfireRemaining = 15;
  updateQuickfireTimerDisplay();
  quickfireTimer = setInterval(() => {
    quickfireRemaining--;
    updateQuickfireTimerDisplay();
    if (quickfireRemaining <= 0) { stopQuickfireTimer(); handleQuickfireTimeout(); }
  }, 1000);
}
function updateQuickfireTimerDisplay() {
  const timerEl = $('quizTimer');
  if (!timerEl) return;
  if (quizSubMode === 'quickfire' && quizMode) {
    timerEl.style.display = '';
    timerEl.textContent = `⏱ ${quickfireRemaining}`;
    timerEl.classList.toggle('urgent', quickfireRemaining <= 5);
  } else {
    timerEl.style.display = 'none';
    timerEl.classList.remove('urgent');
  }
}
function handleQuickfireTimeout() {
  const item = quizQuestions[quizIndex];
  if (!item) return;
  if (quizAnswers.has(item.question.id)) return;
  quizAnswers.set(item.question.id, -1);
  recordAnswer(item.question.id, false);
  renderQuiz();
  scheduleAdvance(900);
}

function renderQuiz() {
  const container = $('quizCard');
  if (!container) return;
  if (quizIndex >= quizQuestions.length) { renderQuizResult(); return; }
  const { question, mcq } = quizQuestions[quizIndex];
  if (!quizSessionSeen.has(question.id)) { quizSessionSeen.add(question.id); markSeen(question.id); }
  const answered = quizAnswers.has(question.id);
  const picked = answered ? quizAnswers.get(question.id) : -1;
  $('quizNum').textContent = quizIndex + 1;
  $('quizTotal').textContent = quizQuestions.length;
  let correctCount = 0;
  quizAnswers.forEach((p, id) => {
    const item = quizQuestions.find(x => x.question.id === id);
    if (item && item.mcq.correctIndex === p) correctCount++;
  });
  $('quizScore').textContent = correctCount;
  $('quizProgressBar').style.width = ((quizIndex) / quizQuestions.length * 100) + '%';
  updateQuickfireTimerDisplay();
  const keys = ['क', 'ख', 'ग', 'घ', 'ङ'];
  const isQuickfire = quizSubMode === 'quickfire';
  container.innerHTML = `
    <div class="quiz-card">
      <div style="margin-bottom:10px"><span class="tag">${escapeHtml(question.category)}</span></div>
      <div class="quiz-q-text">${escapeHtml(question.question)}</div>
      <div class="quiz-options">
        ${mcq.options.map((opt, i) => {
          let cls = 'quiz-opt';
          if (answered) { if (i === mcq.correctIndex) cls += ' correct'; else if (i === picked) cls += ' wrong'; }
          return `<button class="${cls}" data-qi="${i}" ${answered ? 'disabled' : ''}>
            <span class="qkey">${keys[i] || ''}</span><span>${escapeHtml(opt)}</span></button>`;
        }).join('')}
      </div>
      ${answered ? `<div class="quiz-feedback" role="status" aria-live="polite">${picked === mcq.correctIndex
        ? '✅ सही उत्तर!'
        : '❌ गलत — सही उत्तर: <b>' + escapeHtml(mcq.options[mcq.correctIndex]) + '</b>'}</div>` : ''}
    </div>
    ${!isQuickfire ? `<div class="quiz-nav">${answered ? `<button class="quiz-next" id="quizNextBtn">${quizIndex === quizQuestions.length - 1 ? 'नतिजा हेर्नुहोस् →' : 'अर्को →'}</button>` : ''}</div>` : ''}
  `;
  container.querySelectorAll('[data-qi]').forEach(btn => {
    btn.onclick = () => {
      if (quizAnswers.has(question.id)) return;
      const idx = parseInt(btn.dataset.qi, 10);
      quizAnswers.set(question.id, idx);
      const correct = idx === mcq.correctIndex;
      recordAnswer(question.id, correct);
      if (isQuickfire) {
        stopQuickfireTimer();
        if (correct) quickfireScore++;
        renderQuiz();
        scheduleAdvance(correct ? 700 : 1100);
      } else renderQuiz();
    };
  });
  const nextBtn = $('quizNextBtn');
  if (nextBtn) nextBtn.onclick = () => { quizIndex++; renderQuiz(); };
  if (isQuickfire && !answered) startQuickfireTimer();
  else stopQuickfireTimer();
}

function renderQuizResult() {
  stopQuickfireTimer();
  const correct = quizQuestions.filter(q => {
    const p = quizAnswers.get(q.question.id);
    return p !== undefined && p === q.mcq.correctIndex;
  }).length;
  const total = quizQuestions.length;
  const pct = Math.round(correct / total * 100);
  const isQuickfire = quizSubMode === 'quickfire';
  let msg = '';
  if (pct >= 80) msg = '🎉 उत्कृष्ट!';
  else if (pct >= 60) msg = '👍 राम्रो!';
  else if (pct >= 40) msg = '💪 अझै अभ्यास चाहिन्छ।';
  else msg = '📚 अभ्यास जारी राख्नुहोस्।';
  let extraMsg = '';
  if (quizSubMode === 'daily10') extraMsg = '🎯 आजका १० प्रश्न सकियो! भोलि फेरि आउनुहोस्।';
  else if (quizSubMode === 'weak') extraMsg = '💪 कमजोर प्रश्नको अभ्यास भयो।';
  else if (isQuickfire) {
    const newBest = quickfireScore > quickfireBest;
    if (newBest) { quickfireBest = quickfireScore; saveQuickfireBest(); }
    extraMsg = newBest ? `🏆 नयाँ रेकर्ड! (${quickfireBest}/5)` : `🏅 सर्वोत्तम: ${quickfireBest}/5`;
  }
  const wrong = quizQuestions.filter(q => {
    const p = quizAnswers.get(q.question.id);
    return p !== undefined && p !== q.mcq.correctIndex;
  });
  $('quizProgressBar').style.width = '100%';
  const container = $('quizCard');
  container.innerHTML = `
    <div class="quiz-result">
      <div class="score">${correct} / ${total}</div>
      <div class="score-label">${pct}% सही</div>
      <div class="msg">${msg}</div>
      ${extraMsg ? `<div class="msg" style="color:var(--accent);font-size:13px">${extraMsg}</div>` : ''}
      <div class="actions">
        <button class="btn-success" id="quizRestartBtn">↺ फेरि सुरु</button>
        <button class="btn-outline" id="quizExitBtn">बाहिर निस्कने</button>
      </div>
      ${wrong.length ? `
        <div class="quiz-review">
          <h3>❌ गलत उत्तरहरू (${wrong.length})</h3>
          ${wrong.map(({ question, mcq }) => {
            const picked = quizAnswers.get(question.id);
            return `
              <div class="quiz-review-item">
                <div class="q">${escapeHtml(question.question)}</div>
                <div class="a wrong">✗ ${escapeHtml(mcq.options[picked] || '—')}</div>
                <div class="a correct">✓ ${escapeHtml(mcq.options[mcq.correctIndex])}</div>
                <span class="tag">${escapeHtml(question.category)}</span>
              </div>`;
          }).join('')}
        </div>` : ''}
    </div>`;
  $('quizRestartBtn').onclick = () => startQuiz(quizSubMode);
  $('quizExitBtn').onclick = () => exitQuiz();
}

function enterQuiz(subMode = 'normal') { startQuiz(subMode); }
function exitQuiz() {
  cancelAdvance();
  stopQuickfireTimer();
  quizMode = false;
  updateModeUI();
  renderFilters();
  renderList();
  updateStudyButtons();
}

// ========== Study buttons ==========
function updateStudyButtons() {
  const dailyBtn = $('daily10Btn');
  const weakBtn = $('weakBtn');
  if (dailyBtn) {
    const done = dailyStats.answered >= DAILY_GOAL;
    dailyBtn.classList.toggle('daily-done', done);
    dailyBtn.title = done ? '🎯 आजको लक्ष्य पूरा!' : 'आजका १० प्रश्न';
  }
  if (weakBtn) {
    const weak = getWeakQuestions();
    weakBtn.classList.toggle('weak-empty', !weak.length);
    weakBtn.disabled = !weak.length;
    weakBtn.title = weak.length ? `${weak.length} कमजोर प्रश्न` : 'कुनै कमजोर प्रश्न छैन';
  }
}

// ========== Keyboard shortcuts ==========
document.addEventListener('keydown', e => {
  if (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA' || e.target.tagName === 'SELECT') {
    if (e.key === 'Escape' && e.target === searchInput) e.target.blur();
    return;
  }
  const dialogOpen = document.querySelector('.modal-overlay.open');
  if (dialogOpen && e.key === 'Escape') {
    const cm = $('cacheModal'), pm = $('passwordModal');
    if (dialogOpen === cm) closeCacheModal();
    else if (dialogOpen === modal) closeModal();
    else if (dialogOpen === pm) $('passwordCancel').click();
    return;
  }
  if (dialogOpen) return;
  if (e.key === 'Escape') {
    const drawer = $('datasetDrawer');
    if (drawer && drawer.classList.contains('open')) { closeDrawer(); e.preventDefault(); return; }
  }
  if (quizMode) {
    if (e.key === 'Enter') {
      const nextBtn = document.getElementById('quizNextBtn');
      if (nextBtn) { nextBtn.click(); e.preventDefault(); }
    } else if (['1', '2', '3', '4'].includes(e.key)) {
      const optBtns = document.querySelectorAll('.quiz-opt:not(:disabled)');
      const idx = parseInt(e.key, 10) - 1;
      if (optBtns[idx]) { optBtns[idx].click(); e.preventDefault(); }
    }
  } else {
    if (e.key === 'Escape') {
      if (searchInput.value) {
        searchInput.value = '';
        clearSearch.style.display = 'none';
        currentPage = 1; renderList();
        e.preventDefault();
      }
    } else if (e.key === '/' && document.activeElement !== searchInput) {
      searchInput.focus(); e.preventDefault();
    }
  }
});

// ========== Init ==========
document.addEventListener('DOMContentLoaded', async () => {
  loadProgress();
  loadSessionPassword();

  searchInput.addEventListener('input', () => {
    clearSearch.style.display = searchInput.value ? 'block' : 'none';
    currentPage = 1; renderList();
  });
  clearSearch.addEventListener('click', () => {
    searchInput.value = '';
    clearSearch.style.display = 'none';
    currentPage = 1; renderList();
  });
  modal.addEventListener('click', e => { if (e.target === modal) closeModal(); });
  setupPaging();

  datasetSelect.addEventListener('change', handleDatasetChange);
  $('addBtn').addEventListener('click', openAddModal);
  $('cancelBtn').addEventListener('click', closeModal);
  $('saveBtn').addEventListener('click', saveItem);
  $('exportBtn').addEventListener('click', exportData);
  $('importFile').addEventListener('change', importData);
  $('datasetPill').addEventListener('click', openDrawer);
  $('drawerClose').addEventListener('click', closeDrawer);
  $('drawerOverlay').addEventListener('click', closeDrawer);
  $('datasetRefresh').addEventListener('click', refreshDatasets);
  $('clearCacheBtn').addEventListener('click', openCacheClearModal);
  $('cacheCancelBtn').addEventListener('click', closeCacheModal);
  $('cacheClearBtn').addEventListener('click', clearSelectedCaches);
  $('cacheHardReset').addEventListener('click', e => { e.preventDefault(); hardResetAll(); });
  $('cacheModal').addEventListener('click', e => { if (e.target === $('cacheModal')) closeCacheModal(); });
  $('daily10Btn').addEventListener('click', () => enterQuiz('daily10'));
  $('weakBtn').addEventListener('click', () => enterQuiz('weak'));
  $('quickfireBtn').addEventListener('click', () => enterQuiz('quickfire'));

  const dupesBtn = $('dupesBtn');
  if (dupesBtn) dupesBtn.addEventListener('click', () => {
    showDuplicatesOnly = !showDuplicatesOnly;
    dupesBtn.classList.toggle('active', showDuplicatesOnly);
    currentPage = 1;
    renderList();
    if (showDuplicatesOnly && duplicateMap.size === 0) showToast('🎉 कुनै दोहोरिएको प्रश्न छैन');
  });

  $('shuffleBtn').addEventListener('click', () => {
    shuffleOrder = null;
    sortMode = 'random';
    syncSortUI();
    try { localStorage.setItem(SORT_KEY, 'random'); } catch (err) {}
    currentPage = 1; renderList(); showToast('🎲 पुनः मिसाइयो');
  });
  syncSortUI();
  $('sortSelect').addEventListener('change', e => {
    sortMode = e.target.value;
    try { localStorage.setItem(SORT_KEY, sortMode); } catch (err) {}
    shuffleOrder = null; currentPage = 1; renderList();
  });

  const bf = $('bookmarkFilter');
  bf.classList.toggle('active', showBookmarksOnly);
  bf.addEventListener('click', () => {
    showBookmarksOnly = !showBookmarksOnly;
    bf.classList.toggle('active', showBookmarksOnly);
    currentPage = 1; renderList();
  });

  document.querySelectorAll('.mode-tab').forEach(tab => {
    tab.addEventListener('click', () => {
      const wantQuiz = tab.dataset.mode === 'quiz';
      if (wantQuiz && !quizMode) enterQuiz('normal');
      else if (!wantQuiz && quizMode) exitQuiz();
    });
  });

  $('quizRestartTop').addEventListener('click', () => { if (quizMode) startQuiz(quizSubMode); });

  (function setupFilterNav() {
    const filters = $('filters'), prev = $('filterPrev'), next = $('filterNext');
    if (!filters || !prev || !next) return;
    prev.addEventListener('click', () => filters.scrollBy({ left: -240, behavior: 'smooth' }));
    next.addEventListener('click', () => filters.scrollBy({ left: 240, behavior: 'smooth' }));
    filters.addEventListener('scroll', updateFilterNav, { passive: true });
    window.addEventListener('resize', updateFilterNav, { passive: true });
  })();

  loadUserQuestions();
  loadBookmarks();
  showSkeleton();
  updateStatsBar();

  try {
    const last = localStorage.getItem(LAST_DATASET_KEY);
    if (last) activeSource = last;
  } catch (e) {}

  $('datasetPillText').textContent = '…';
  $('datasetBody').innerHTML = '<div class="dataset-empty">GitHub बाट फाइल सूची लोड हुँदै…</div>';

  try {
    await loadManifest();
    buildDatasetSelect();
    await loadDirectJsonFiles();
    renderFilters();
    renderList();
    updateStatsBar();
    updateStudyButtons();
    if (allQuestions.length) showToast(`✅ ${allQuestions.length} unique प्रश्न लोड भयो`, false, 'success');
  } catch (e) {
    listContainer.innerHTML = '';
    $('datasetBody').innerHTML = '<div class="dataset-empty" style="color:var(--danger)">लोड त्रुटि: ' + escapeHtml((e && e.message) || e) + '</div>';
    showToast('लोड गर्दा त्रुटि', true);
  }
});
