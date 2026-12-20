#!/usr/bin/env node
/*
 * MicheleBet push sender + Diario IA automatico (GitHub Actions, polling + dedupe).
 * Secrets required in GitHub Actions:
 *   FIREBASE_SERVICE_ACCOUNT_JSON  (complete JSON of a dedicated service account)
 * Optional env: FIREBASE_DB_URL, ADMIN_EMAIL, DRY_RUN=true, BASELINE_ONLY=true
 * No secret is printed. FCM messages are data-only; sw.js displays them.
 */
import crypto from 'node:crypto';

const DB_URL = (process.env.FIREBASE_DB_URL || 'https://michelebetdb-default-rtdb.europe-west1.firebasedatabase.app').replace(/\/$/, '');
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || 'michelebetbonus@gmail.com').toLowerCase();
const DRY_RUN = process.env.DRY_RUN === 'true';
const BASELINE_ONLY = process.env.BASELINE_ONLY === 'true';
const APP_URL = process.env.APP_URL || 'https://michelebetofficial.netlify.app/';
const MAX_EVENTS_PER_RUN = 80;
const STATE_RETENTION_MS = 45 * 24 * 60 * 60 * 1000;

function parseServiceAccount() {
  const raw = process.env.FIREBASE_SERVICE_ACCOUNT_JSON;
  if (!raw) throw new Error('Manca il secret GitHub FIREBASE_SERVICE_ACCOUNT_JSON');
  let sa;
  try { sa = JSON.parse(raw); } catch { throw new Error('FIREBASE_SERVICE_ACCOUNT_JSON non è JSON valido'); }
  for (const key of ['project_id', 'client_email', 'private_key']) {
    if (!sa[key]) throw new Error(`Service account incompleto: manca ${key}`);
  }
  return sa;
}
const b64url = value => Buffer.from(value).toString('base64url');
async function accessToken(sa) {
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claim = b64url(JSON.stringify({
    iss: sa.client_email,
    scope: 'https://www.googleapis.com/auth/firebase.database https://www.googleapis.com/auth/firebase.messaging https://www.googleapis.com/auth/userinfo.email',
    aud: 'https://oauth2.googleapis.com/token', iat: now, exp: now + 3600
  }));
  const unsigned = `${header}.${claim}`;
  const signature = crypto.sign('RSA-SHA256', Buffer.from(unsigned), sa.private_key).toString('base64url');
  const response = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: `${unsigned}.${signature}` })
  });
  const json = await response.json().catch(() => ({}));
  if (!response.ok || !json.access_token) throw new Error(`OAuth Google fallito (${response.status})`);
  return json.access_token;
}
let TOKEN = '';
async function db(path, options = {}) {
  const response = await fetch(`${DB_URL}${path}`, {
    ...options,
    headers: { Authorization: `Bearer ${TOKEN}`, 'Content-Type': 'application/json', ...(options.headers || {}) }
  });
  if (!response.ok) throw new Error(`Firebase RTDB ${path} -> HTTP ${response.status}`);
  return response.status === 204 ? null : response.json().catch(() => null);
}
const hash = value => crypto.createHash('sha256').update(String(value)).digest('hex').slice(0, 32);
const clean = (value, max = 140) => String(value ?? '').replace(/\s+/g, ' ').trim().slice(0, max);
const asObject = value => value && typeof value === 'object' && !Array.isArray(value) ? value : {};
const asArray = value => Array.isArray(value) ? value : Object.values(asObject(value));

function recipientsFor(event, tokensByUid, prefsByUid, usersByUid) {
  const out = [];
  for (const [uid, tokenMap] of Object.entries(asObject(tokensByUid))) {
    const prefs = asObject(prefsByUid?.[uid]);
    if (prefs.enabled !== true) continue;
    if (event.audience === 'admin') {
      const isAdmin = Object.values(asObject(tokenMap)).some(t => t?.isAdmin === true || String(t?.email || '').toLowerCase() === ADMIN_EMAIL);
      if (!isAdmin || prefs.admin === false) continue;
    } else if (event.audience === 'user') {
      if (uid !== event.uid || prefs.privata === false) continue;
    } else {
      if (prefs[event.category] === false) continue;
      if (event.category === 'bomba' && !(usersByUid?.[uid]?.vip === true || Object.values(asObject(tokenMap)).some(t => t?.isAdmin))) continue;
    }
    for (const [tokenId, record] of Object.entries(asObject(tokenMap))) {
      if (record?.enabled !== false && typeof record?.token === 'string' && record.token.length >= 80) {
        out.push({ uid, tokenId, token: record.token });
      }
    }
  }
  return out;
}

async function sendFcm(sa, recipient, event) {
  if (DRY_RUN) return { ok: true, dryRun: true };
  const response = await fetch(`https://fcm.googleapis.com/v1/projects/${encodeURIComponent(sa.project_id)}/messages:send`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${TOKEN}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ message: {
      token: recipient.token,
      data: {
        title: clean(event.title, 80), body: clean(event.body, 180),
        url: event.url, category: event.category, tag: clean(event.tag || event.id, 80)
      },
      webpush: { headers: { Urgency: event.urgent ? 'high' : 'normal', TTL: '86400' } }
    } })
  });
  const json = await response.json().catch(() => ({}));
  if (response.ok) return { ok: true };
  const status = json?.error?.status || '';
  const invalid = response.status === 404 || status === 'UNREGISTERED' || status === 'INVALID_ARGUMENT';
  return { ok: false, invalid, status: status || `HTTP_${response.status}` };
}

/* Bomba availability: mirrors the app windows and checks only that a valid
   10-12 leg combination exists. It never sends selections in the push. */
function romeParts(date = new Date()) {
  return Object.fromEntries(new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Europe/Rome', weekday: 'short', year: 'numeric', month: '2-digit', day: '2-digit'
  }).formatToParts(date).map(p => [p.type, p.value]));
}
function addDaysIso(iso, days) { const d = new Date(`${iso}T12:00:00Z`); d.setUTCDate(d.getUTCDate() + days); return d.toISOString().slice(0, 10); }
function eventIsoDate(event) {
  if (event.startsAt) { const p = romeParts(new Date(event.startsAt)); return `${p.year}-${p.month}-${p.day}`; }
  const raw = String(event.matchDate || '');
  if (/^\d{2}\/\d{2}\/\d{4}$/.test(raw)) { const [d, m, y] = raw.split('/'); return `${y}-${m}-${d}`; }
  return raw.slice(0, 10);
}
function eventStart(event) {
  if (event.startsAt) return new Date(event.startsAt);
  const time = /^\d{2}:\d{2}/.test(event.time || '') ? event.time.slice(0, 5) : '23:59';
  return new Date(`${eventIsoDate(event)}T${time}:00+01:00`);
}
function selections(event) {
  const markets = {};
  for (const m of asArray(event.markets)) if (m?.label && Number(m.odd) > 1) markets[m.label] = Number(m.odd);
  const probs = {};
  if (markets['1 Fisso'] && markets.X && markets['2 Fisso']) {
    const sum = ['1 Fisso', 'X', '2 Fisso'].reduce((a, k) => a + 1 / markets[k], 0);
    for (const k of ['1 Fisso', 'X', '2 Fisso']) probs[k] = (1 / markets[k]) / sum;
    probs['1X'] = probs['1 Fisso'] + probs.X; probs.X2 = probs.X + probs['2 Fisso']; probs['12'] = probs['1 Fisso'] + probs['2 Fisso'];
  }
  if (markets['Over 2.5'] && markets['Under 2.5']) {
    const sum = 1 / markets['Over 2.5'] + 1 / markets['Under 2.5'];
    probs['Over 2.5'] = (1 / markets['Over 2.5']) / sum; probs['Under 2.5'] = (1 / markets['Under 2.5']) / sum;
  }
  return Object.keys(probs).filter(k => markets[k] && markets[k] >= 1.15 && markets[k] <= 2)
    .map(k => ({ odd: markets[k], prob: probs[k] }));
}
function bombaExists(events) {
  const byEvent = events.filter(e => Number(e.marketScore || 0) >= 70).map(selections).filter(x => x.length);
  let states = [{ logP: 0, logOdd: 0, count: 0 }];
  for (const options of byEvent) {
    const next = [...states];
    for (const state of states) {
      if (state.count >= 12) continue;
      for (const option of options) next.push({ logP: state.logP + Math.log(option.prob), logOdd: state.logOdd + Math.log(option.odd), count: state.count + 1 });
    }
    const buckets = new Map();
    for (const state of next) {
      const key = `${state.count}:${Math.round(state.logOdd / 0.02)}`;
      if (!buckets.has(key) || state.logP > buckets.get(key).logP) buckets.set(key, state);
    }
    states = [...buckets.values()];
    if (states.length > 24000) states.sort((a, b) => b.logP - a.logP).splice(24000);
  }
  return states.some(s => s.count >= 10 && s.count <= 12 && Math.exp(s.logOdd) >= 70 && Math.exp(s.logOdd) <= 90);
}
function bombaEvents(iaEvents, publicBomba, now = new Date()) {
  if (publicBomba?.id) {
    // Id con timestamp di pubblicazione: una ripubblicazione genera una nuova
    // notifica, i run ripetuti della stessa pubblicazione restano deduplicati.
    const stamp = publicBomba.updatedAt || publicBomba.publishedAt || '';
    return [{ id: `bomba:${publicBomba.id}${stamp ? `:${stamp}` : ''}`, category: 'bomba', audience: 'all', urgent: false,
      title: '👑 Bomba VIP disponibile', body: `${clean(publicBomba.title || 'Bomba VIP MicheleBet')} è disponibile nell’Area VIP. 18+ · nessuna garanzia.`,
      url: `${APP_URL}?open=vip`, tag: `bomba-${publicBomba.id}${stamp ? `-${stamp}` : ''}` }];
  }
  const updatedMs = iaEvents?.updatedAt ? new Date(iaEvents.updatedAt).getTime() : NaN;
  if (!Number.isFinite(updatedMs) || now.getTime() - updatedMs > 36 * 3600000 || updatedMs - now.getTime() > 3600000) return [];
  const p = romeParts(now); const today = `${p.year}-${p.month}-${p.day}`; const windows = [];
  const weekendOffset = { Fri: 0, Sat: 1, Sun: 2, Mon: 3 }[p.weekday];
  if (weekendOffset !== undefined) { const start = addDaysIso(today, -weekendOffset); windows.push({ id: `weekend-${start}`, title: 'Bomba VIP Weekend', start, end: addDaysIso(start, 3), cupsOnly: false }); }
  const cupOffset = { Mon: -1, Tue: 0, Wed: 1, Thu: 2 }[p.weekday];
  if (cupOffset !== undefined) { const start = addDaysIso(today, -cupOffset); windows.push({ id: `coppe-${addDaysIso(start, -1)}`, title: 'Bomba VIP Coppe', start, end: addDaysIso(start, 2), cupsOnly: true }); }
  const cupRe = /(champions|europa league|conference|coppa|cup|fa cup|efl|king cup|coupe|pokal)/i;
  const events = [];
  for (const win of windows) {
    const inWindow = asArray(iaEvents?.events).filter(e => {
      const date = eventIsoDate(e);
      return date >= win.start && date <= win.end && eventStart(e) > now && (!win.cupsOnly || cupRe.test(`${e.league || ''} ${e.leagueFull || ''}`));
    });
    // Id legato all'aggiornamento dati (ia_events.updatedAt): se la Bomba torna
    // disponibile dopo un nuovo sync nella stessa finestra (es. weekend ven->lun)
    // parte una nuova notifica; stesso sync = stesso id, dedupe nei run ripetuti.
    if (inWindow.length && bombaExists(inWindow)) events.push({
      id: `bomba:${win.id}:${new Date(updatedMs).toISOString()}`, category: 'bomba', audience: 'all', urgent: false,
      title: '👑 Bomba VIP disponibile', body: `${win.title} è disponibile nell’Area VIP. Giocata ad altissimo rischio, nessuna garanzia. 18+`,
      url: `${APP_URL}?open=vip`, tag: `bomba-${win.id}-${updatedMs}` });
  }
  return events;
}

/* ================= Diario IA automatico (aiDiary) =================
 * Snapshot giornaliero deterministico di Singola IA e Raddoppio IA con le
 * stesse regole dell'app, salvato in /aiDiary/days/{YYYY-MM-DD}. Una volta
 * salvata, la selezione del giorno NON cambia se le quote si muovono.
 * Stake convenzionale dichiarato: 10U per Singola e 10U per Raddoppio.
 * Settlement da /match_results (nodo top-level, formato reale:
 * {id:{home,away,finalScore:"2-1",status:"FT"}}), con fallback su
 * ia_events.match_results se un domani fosse spostato li'.
 * DRY_RUN: calcola e logga, non scrive nulla.
 * BASELINE_ONLY: riguarda solo le notifiche; snapshot e settlement del
 * Diario IA girano comunque (sono idempotenti e non inviano nulla).
 */
export const AI_DIARY_STAKE_UNITS = 10;
const AI_DIARY_MAX_STALE_MS = 36 * 3600000;

function romeTodayIso(now = new Date()) {
  const p = romeParts(now);
  return `${p.year}-${p.month}-${p.day}`;
}
// Converte una data/ora Europe/Rome in istante UTC (gestisce ora legale).
function romeWallToUtc(isoDate, time) {
  const [y, m, d] = isoDate.split('-').map(Number);
  const [hh, mm] = String(time || '23:59').slice(0, 5).split(':').map(Number);
  let guess = Date.UTC(y, m - 1, d, hh || 0, mm || 0);
  for (let i = 0; i < 2; i++) {
    const parts = Object.fromEntries(new Intl.DateTimeFormat('en-GB', {
      timeZone: 'Europe/Rome', year: 'numeric', month: '2-digit', day: '2-digit',
      hour: '2-digit', minute: '2-digit', hour12: false
    }).formatToParts(new Date(guess)).map(p => [p.type, p.value]));
    const asUtc = Date.UTC(+parts.year, +parts.month - 1, +parts.day, +parts.hour % 24, +parts.minute);
    guess += Date.UTC(y, m - 1, d, hh || 0, mm || 0) - asUtc;
  }
  return new Date(guess);
}
function aiEventStart(event) {
  if (event.startsAt && !Number.isNaN(Date.parse(event.startsAt))) return new Date(event.startsAt);
  const iso = eventIsoDate(event);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(iso)) return new Date(NaN);
  return romeWallToUtc(iso, /^\d{2}:\d{2}/.test(event.time || '') ? event.time : '23:59');
}
// Replica esatta di selectionsFromEvent() dell'app: probabilita' no-vig da
// 1X2 e Over/Under 2.5; sono incluse solo le label presenti in markets con
// una quota (nel feed reale 1X/X2/12 hanno una quota derivata, quindi
// possono essere selezionate, esattamente come nell'app).
export function aiSelectionsFromEvent(event) {
  const markets = {};
  for (const m of asArray(event.markets)) {
    if (m?.label && Number(m.odd) > 1) markets[m.label] = { ...m, odd: Number(m.odd) };
  }
  const probs = {};
  if (markets['1 Fisso'] && markets.X && markets['2 Fisso']) {
    const s = ['1 Fisso', 'X', '2 Fisso'].reduce((a, k) => a + 1 / markets[k].odd, 0);
    for (const k of ['1 Fisso', 'X', '2 Fisso']) probs[k] = (1 / markets[k].odd) / s;
    probs['1X'] = probs['1 Fisso'] + probs.X;
    probs.X2 = probs.X + probs['2 Fisso'];
    probs['12'] = probs['1 Fisso'] + probs['2 Fisso'];
  }
  if (markets['Over 2.5'] && markets['Under 2.5']) {
    const s = 1 / markets['Over 2.5'].odd + 1 / markets['Under 2.5'].odd;
    probs['Over 2.5'] = (1 / markets['Over 2.5'].odd) / s;
    probs['Under 2.5'] = (1 / markets['Under 2.5'].odd) / s;
  }
  return Object.keys(probs).filter(label => markets[label]).map(label => ({
    eventId: event.id || `${event.home}-${event.away}-${event.matchDate}`,
    date: eventIsoDate(event), time: event.time || '', startsAt: event.startsAt || null,
    league: event.leagueFull || event.league || '',
    home: event.home || '', away: event.away || '', match: `${event.home} – ${event.away}`,
    label, odd: markets[label].odd, prob: probs[label],
    edge: probs[label] * markets[label].odd - 1,
    marketScore: Number(event.marketScore || 0), bookmaker: markets[label].bookmaker || ''
  }));
}
export function chooseAiSingola(rows, excludeEventIds = new Set()) {
  return rows.filter(r => r.odd >= 1.70 && r.odd <= 2.00 && r.marketScore >= 70 && !excludeEventIds.has(r.eventId))
    .sort((a, b) => b.prob - a.prob || b.edge - a.edge || b.marketScore - a.marketScore)[0] || null;
}
export function chooseAiRaddoppio(rows, singola) {
  const legs = rows.filter(r => r.odd >= 1.25 && r.odd <= 1.60 && r.prob >= 0.62 && r.marketScore >= 70
    && (!singola || r.eventId !== singola.eventId));
  let best = null;
  for (let i = 0; i < legs.length; i++) for (let j = i + 1; j < legs.length; j++) {
    const a = legs[i], b = legs[j];
    if (a.eventId === b.eventId) continue;
    const total = a.odd * b.odd;
    if (total < 1.90 || total > 2.10) continue;
    const prob = a.prob * b.prob;
    if (!best || prob > best.prob) best = { legs: [a, b], odd: total, prob };
  }
  return best;
}
const round4 = v => Math.round(Number(v) * 10000) / 10000;
function aiLegSnapshot(leg) {
  return {
    eventId: leg.eventId, home: leg.home, away: leg.away, match: leg.match,
    league: leg.league, date: leg.date, time: leg.time, startsAt: leg.startsAt,
    label: leg.label, odd: round4(leg.odd), prob: round4(leg.prob),
    marketScore: leg.marketScore, bookmaker: leg.bookmaker,
    status: 'pending', finalScore: null
  };
}
function aiEntrySnapshot(type, pick) {
  const legs = type === 'singola' ? [pick] : pick.legs;
  return {
    type, legs: legs.map(aiLegSnapshot),
    totalOdds: round4(type === 'singola' ? pick.odd : pick.odd),
    combinedProbability: round4(type === 'singola' ? pick.prob : pick.prob),
    stakeUnits: AI_DIARY_STAKE_UNITS,
    status: 'pending', profitUnits: null, settledAt: null
  };
}
/* Candidato snapshot: prima data futura (da oggi Europe/Rome) con Singola e
 * Raddoppio entrambi validi, come fa l'app. Se nessuna data ha entrambi ma
 * OGGI ha una sola selezione valida, snapshot parziale trasparente di oggi
 * (l'altra puo' essere completata in un run successivo, senza toccare la
 * prima). Dati stale >36h o partite gia' iniziate: nessuno snapshot. */
export function planAiSnapshot(iaEvents, now = new Date()) {
  const updatedMs = iaEvents?.updatedAt ? new Date(iaEvents.updatedAt).getTime() : NaN;
  if (!Number.isFinite(updatedMs)) return { ok: false, reason: 'ia_events senza updatedAt valido' };
  if (now.getTime() - updatedMs > AI_DIARY_MAX_STALE_MS) return { ok: false, reason: 'dati IA stale (>36h)' };
  if (updatedMs - now.getTime() > 3600000) return { ok: false, reason: 'updatedAt IA nel futuro' };
  const today = romeTodayIso(now);
  const future = asArray(iaEvents?.events).filter(e => {
    const start = aiEventStart(e);
    return Number.isFinite(start.getTime()) && start > now && eventIsoDate(e) >= today;
  });
  const dates = [...new Set(future.map(eventIsoDate))].sort();
  let todayPartial = null;
  for (const date of dates) {
    const rows = future.filter(e => eventIsoDate(e) === date).flatMap(aiSelectionsFromEvent);
    const singola = chooseAiSingola(rows);
    const raddoppio = chooseAiRaddoppio(rows, singola);
    if (singola && raddoppio) return { ok: true, date, singola, raddoppio, partial: false };
    if (date === today && (singola || raddoppio)) todayPartial = { ok: true, date, singola, raddoppio, partial: true };
  }
  if (todayPartial) return todayPartial;
  return { ok: false, reason: 'nessuna selezione IA valida nelle partite future' };
}
const normName = v => String(v ?? '').normalize('NFD').replace(/[̀-ͯ]/g, '')
  .toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim();
export function evaluateAiLabel(label, homeGoals, awayGoals) {
  const total = homeGoals + awayGoals;
  switch (String(label || '').trim()) {
    case '1 Fisso': case '1': return homeGoals > awayGoals;
    case 'X': return homeGoals === awayGoals;
    case '2 Fisso': case '2': return awayGoals > homeGoals;
    case '1X': return homeGoals >= awayGoals;
    case 'X2': return awayGoals >= homeGoals;
    case '12': return homeGoals !== awayGoals;
    case 'Over 2.5': return total >= 3;
    case 'Under 2.5': return total <= 2;
    default: return null; // label sconosciuta: mai chiudere
  }
}
/* Trova il risultato di una gamba senza falsi positivi:
 * 1) match esatto per eventId, verificando home/away se presenti;
 * 2) fallback solo se UNICO match per home+away normalizzati.
 * Ambiguo, incoerente o non FT => null (resta in attesa). */
export function findAiResult(leg, matchResults) {
  const results = asObject(matchResults);
  const parse = r => {
    if (!r || typeof r !== 'object') return null;
    if (r.status && !/^(ft|finished|completed|full.?time)$/i.test(String(r.status).trim())) return null;
    const m = String(r.finalScore ?? r.score ?? '').trim().match(/^(\d+)\s*[-:]\s*(\d+)$/);
    if (!m) return null;
    return { homeGoals: Number(m[1]), awayGoals: Number(m[2]), finalScore: `${m[1]}-${m[2]}` };
  };
  const namesOk = r => (!r.home || normName(r.home) === normName(leg.home))
    && (!r.away || normName(r.away) === normName(leg.away));
  const byId = results[leg.eventId]
    || Object.values(results).find(r => r && (r.id === leg.eventId || r.eventId === leg.eventId));
  if (byId) return namesOk(byId) ? parse(byId) : null;
  const candidates = Object.values(results).filter(r => r
    && normName(r.home) === normName(leg.home) && normName(r.away) === normName(leg.away));
  if (candidates.length !== 1) return null;
  return parse(candidates[0]);
}
function settleAiEntry(entry, matchResults, now) {
  if (!entry || !Array.isArray(entry.legs)) return false;
  let changed = false;
  for (const leg of entry.legs) {
    if (leg.status === 'won' || leg.status === 'lost') continue;
    const start = leg.startsAt ? new Date(leg.startsAt) : romeWallToUtc(leg.date || '9999-12-31', leg.time);
    if (Number.isFinite(start.getTime()) && start > now) continue; // risultato impossibile: ambiguo
    const result = findAiResult(leg, matchResults);
    if (!result) continue;
    const won = evaluateAiLabel(leg.label, result.homeGoals, result.awayGoals);
    if (won === null) continue;
    leg.status = won ? 'won' : 'lost';
    leg.finalScore = result.finalScore;
    changed = true;
  }
  const stake = Number(entry.stakeUnits) || AI_DIARY_STAKE_UNITS;
  let status = 'pending', profit = null;
  if (entry.legs.some(l => l.status === 'lost')) { status = 'lost'; profit = -stake; }
  else if (entry.legs.length && entry.legs.every(l => l.status === 'won')) {
    status = 'won'; profit = round4(stake * (Number(entry.totalOdds) - 1));
  }
  if (entry.status !== status || entry.profitUnits !== profit) {
    entry.status = status; entry.profitUnits = profit;
    entry.settledAt = status === 'pending' ? null : now.toISOString();
    changed = true;
  }
  return changed;
}
/* Funzione pura: dato lo stato corrente, restituisce le scritture da fare
 * (una per giorno modificato) e i log. Idempotente: rieseguirla sullo stato
 * aggiornato non produce altre scritture. */
export function buildAiDiaryUpdate({ iaEvents, matchResults, aiDiary, now = new Date() }) {
  const logs = [];
  const days = JSON.parse(JSON.stringify(asObject(aiDiary?.days)));
  const dirty = new Set();
  const results = matchResults && Object.keys(asObject(matchResults)).length
    ? matchResults : iaEvents?.match_results;

  // 1) Snapshot (o completamento della parte mancante di un giorno parziale)
  const plan = planAiSnapshot(iaEvents, now);
  if (!plan.ok) {
    logs.push(`Diario IA: nessuno snapshot (${plan.reason}).`);
  } else {
    const existing = days[plan.date];
    if (!existing) {
      days[plan.date] = {
        date: plan.date, createdAt: now.toISOString(),
        sourceUpdatedAt: iaEvents.updatedAt || null,
        singola: plan.singola ? aiEntrySnapshot('singola', plan.singola) : null,
        raddoppio: plan.raddoppio ? aiEntrySnapshot('raddoppio', plan.raddoppio) : null,
        partial: plan.partial === true
      };
      dirty.add(plan.date);
      logs.push(`Diario IA: snapshot ${plan.date} creato (${plan.partial ? 'parziale: una sola selezione valida' : 'Singola + Raddoppio'}).`);
    } else if ((!existing.singola && plan.singola) || (!existing.raddoppio && plan.raddoppio)) {
      // Completa solo la parte mancante; mai sostituire quella gia' salvata.
      // Se il Raddoppio esiste gia', la Singola non deve riusare le sue partite.
      if (!existing.singola && plan.singola) {
        const used = new Set((existing.raddoppio?.legs || []).map(l => l.eventId));
        if (used.has(plan.singola.eventId)) {
          const rows = asArray(iaEvents?.events)
            .filter(e => eventIsoDate(e) === plan.date && aiEventStart(e) > now)
            .flatMap(aiSelectionsFromEvent);
          const alt = chooseAiSingola(rows, used);
          if (alt) { existing.singola = aiEntrySnapshot('singola', alt); dirty.add(plan.date); }
        } else { existing.singola = aiEntrySnapshot('singola', plan.singola); dirty.add(plan.date); }
      }
      if (!existing.raddoppio && plan.raddoppio) {
        const singolaEvent = existing.singola?.legs?.[0]?.eventId;
        let candidate = plan.raddoppio;
        if (candidate.legs.some(l => l.eventId === singolaEvent)) {
          // Ricalcola escludendo la partita della Singola gia' salvata.
          const rows = asArray(iaEvents?.events)
            .filter(e => eventIsoDate(e) === plan.date && aiEventStart(e) > now)
            .flatMap(aiSelectionsFromEvent);
          candidate = chooseAiRaddoppio(rows, { eventId: singolaEvent });
        }
        if (candidate) {
          existing.raddoppio = aiEntrySnapshot('raddoppio', candidate);
          dirty.add(plan.date);
        }
      }
      if (dirty.has(plan.date)) {
        existing.partial = !(existing.singola && existing.raddoppio);
        logs.push(`Diario IA: snapshot ${plan.date} completato (parte mancante aggiunta, selezione esistente invariata).`);
      } else {
        logs.push(`Diario IA: snapshot ${plan.date} gia' presente, nessuna modifica.`);
      }
    } else {
      logs.push(`Diario IA: snapshot ${plan.date} gia' presente, nessuna modifica.`);
    }
  }

  // 2) Settlement di tutti i giorni non chiusi
  for (const [date, day] of Object.entries(days)) {
    if (!day || typeof day !== 'object') continue;
    let changed = false;
    for (const type of ['singola', 'raddoppio']) {
      if (day[type] && settleAiEntry(day[type], results, now)) changed = true;
    }
    if (changed) { dirty.add(date); logs.push(`Diario IA: risultati aggiornati per ${date}.`); }
  }

  return {
    writes: [...dirty].sort().map(date => ({ date, day: days[date] })),
    logs, plan
  };
}
export async function updateAiDiary({ iaEvents, matchResults, aiDiary }) {
  const { writes, logs } = buildAiDiaryUpdate({ iaEvents, matchResults, aiDiary });
  for (const line of logs) console.log(line);
  if (DRY_RUN) {
    console.log(`Diario IA (dry-run): ${writes.length} giorn${writes.length === 1 ? 'o' : 'i'} da scrivere, nessuna scrittura effettuata.`);
    return;
  }
  for (const { date, day } of writes) {
    await db(`/aiDiary/days/${date}.json`, { method: 'PUT', body: JSON.stringify(day) });
  }
  if (writes.length || !aiDiary?.meta) {
    await db('/aiDiary/meta.json', { method: 'PUT', body: JSON.stringify({
      version: 1, stakeUnits: AI_DIARY_STAKE_UNITS,
      note: 'Snapshot automatico Singola/Raddoppio IA. Stake convenzionale 10U ciascuno. Probabilita di mercato, nessuna garanzia.',
      updatedAt: new Date().toISOString()
    }) });
  }
  console.log(`Diario IA: ${writes.length} giorn${writes.length === 1 ? 'o aggiornato' : 'i aggiornati'}.`);
}

export function collectEvents({ vipRequests, privateSupport, data, iaEvents, publicBomba, now = new Date() }) {
  const events = [];
  for (const [uid, request] of Object.entries(asObject(vipRequests))) {
    const stamp = Number(request?.updatedAt || request?.createdAt || 0);
    if (request?.status === 'pending') events.push({
      id: `vip-request:${uid}:${stamp}`, category: 'admin', audience: 'admin', uid, urgent: true,
      title: '👑 Nuova richiesta VIP', body: `${clean(request.nickname || request.email || 'Un utente')} ha chiesto l’attivazione VIP.`,
      url: `${APP_URL}?open=admin-privata`, tag: `vip-request-${uid}` });
    if (['approved', 'needs_verification', 'rejected'].includes(request?.status)) {
      const copy = {
        approved: ['✅ VIP approvato', 'Il tuo VIP MicheleBet è attivo. Apri l’Area VIP per vedere la Bomba.'],
        needs_verification: ['🔎 Serve una verifica VIP', 'Michele ha bisogno di un’ulteriore verifica. Apri la chat privata.'],
        rejected: ['Richiesta VIP non approvata', 'Apri la chat privata: se pensi ci sia un errore, rispondi a Michele.']
      }[request.status];
      events.push({ id: `vip-status:${uid}:${request.status}:${stamp}`, category: 'privata', audience: 'user', uid, urgent: true,
        title: copy[0], body: copy[1], url: `${APP_URL}?open=privata`, tag: `vip-status-${uid}` });
    }
  }
  for (const [uid, thread] of Object.entries(asObject(privateSupport))) {
    for (const [messageId, msg] of Object.entries(asObject(thread?.messages))) {
      if (!msg || msg.kind === 'vip_request' || msg.kind === 'system') continue; // covered by request/status events
      if (msg.senderRole === 'user') events.push({
        id: `private-user:${uid}:${messageId}`, category: 'admin', audience: 'admin', uid, urgent: true,
        title: '✉️ Nuovo messaggio privato', body: `${clean(msg.nickname || 'Un utente')}: ${clean(msg.text || 'Ha inviato uno screenshot', 100)}`,
        url: `${APP_URL}?open=admin-privata`, tag: `private-admin-${uid}` });
      if (msg.senderRole === 'admin') events.push({
        id: `private-admin:${uid}:${messageId}`, category: 'privata', audience: 'user', uid, urgent: true,
        title: '✉️ Michele ti ha risposto', body: clean(msg.text || 'Nuovo messaggio nella chat privata.', 120),
        url: `${APP_URL}?open=privata`, tag: `private-user-${uid}` });
    }
  }
  const todayRome = (() => { const p = romeParts(now); return `${p.year}-${p.month}-${p.day}`; })();
  const pickEvent = (row, category, label) => {
    if (!row || String(row.date || '') < todayRome) return;
    if (row.esito && !/attesa|pending/i.test(String(row.esito))) return;
    const identity = row.id || hash(JSON.stringify(row));
    const detail = category === 'singola'
      ? `${clean(row.match || 'Singola')} · ${clean(row.pick || '')} · quota ${clean(row.quota || '')}`
      : `${asArray(row.matches).length} partite · quota totale ${clean(row.quota || '')}`;
    events.push({ id: `${category}:${identity}:${hash(JSON.stringify(row))}`, category, audience: 'all', urgent: false,
      title: `⚡ Nuovo ${label} di Michele`, body: `${detail}. 18+ · nessuna garanzia.`,
      url: `${APP_URL}?open=${category}`, tag: category });
  };
  for (const row of asArray(data?.singolaData)) pickEvent(row, 'singola', 'Singola');
  for (const row of asArray(data?.raddoppioData)) pickEvent(row, 'raddoppio', 'Raddoppio');
  events.push(...bombaEvents(iaEvents, publicBomba, now));
  return events;
}

async function main() {
  const sa = parseServiceAccount();
  TOKEN = await accessToken(sa);
  const [stateRaw, tokens, prefs, users, vipRequests, privateSupport, data, iaEvents, publicBomba, matchResults, aiDiary] = await Promise.all([
    db('/notificationState.json'), db('/notificationTokens.json'), db('/notificationPrefs.json'), db('/users.json'),
    db('/vipRequests.json'), db('/privateSupport.json'), db('/data.json'), db('/ia_events.json'), db('/publicVipBombs/current.json'),
    db('/match_results.json').catch(() => null), db('/aiDiary.json').catch(() => null)
  ]);
  // Diario IA: idempotente, non invia notifiche. Un suo errore non deve
  // bloccare le notifiche, ma resta visibile nei log del workflow.
  try { await updateAiDiary({ iaEvents, matchResults, aiDiary }); }
  catch (error) { console.error(`Diario IA: errore non bloccante: ${error.message}`); }
  const firstRun = !stateRaw?.initializedAt;
  const seen = { ...asObject(stateRaw?.seen) };
  const events = collectEvents({ vipRequests, privateSupport, data, iaEvents, publicBomba });
  const fresh = events.filter(e => !seen[hash(e.id)]).slice(0, MAX_EVENTS_PER_RUN);
  let sent = 0, failed = 0, invalidTokens = 0;
  if (!firstRun && !BASELINE_ONLY) {
    for (const event of fresh) {
      const recipients = recipientsFor(event, tokens, prefs, users);
      let delivered = 0;
      for (const recipient of recipients) {
        const result = await sendFcm(sa, recipient, event);
        if (result.ok) { sent++; delivered++; }
        else {
          failed++;
          if (result.invalid && !DRY_RUN) {
            invalidTokens++;
            await db(`/notificationTokens/${recipient.uid}/${recipient.tokenId}.json`, { method: 'DELETE' }).catch(() => null);
          }
        }
      }
      // Mark seen even with zero recipients: enabling later must not replay old events.
      seen[hash(event.id)] = Date.now();
      console.log(`${event.category}: ${recipients.length} dispositivi, ${delivered} invii accettati da FCM`);
    }
  } else {
    for (const event of events) seen[hash(event.id)] = Date.now();
    console.log(`Baseline notifiche: ${events.length} eventi esistenti registrati senza invio.`);
  }
  const cutoff = Date.now() - STATE_RETENTION_MS;
  for (const [key, value] of Object.entries(seen)) if (Number(value) < cutoff) delete seen[key];
  if (!DRY_RUN) await db('/notificationState.json', { method: 'PUT', body: JSON.stringify({
    initializedAt: stateRaw?.initializedAt || Date.now(), updatedAt: Date.now(), seen
  }) });
  console.log(`Fine: eventi nuovi=${firstRun || BASELINE_ONLY ? 0 : fresh.length}, invii=${sent}, errori=${failed}, token rimossi=${invalidTokens}, dryRun=${DRY_RUN}`);
}
if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch(error => { console.error(error.message); process.exit(1); });
}
