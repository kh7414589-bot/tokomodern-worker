const DEFAULT_CENTER = '6282229999020';
const ADMIN_ID = 'ADMIN';
const ADMIN_WA = '6281346657177';
const DEFAULT_PPOB_COMMISSION = 100;

function pemToArrayBuffer(pem) {
  const b64 = String(pem || '')
    .replace(/-----BEGIN [^-]+-----/g, '')
    .replace(/-----END [^-]+-----/g, '')
    .replace(/\s+/g, '');
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes.buffer;
}

function bytesToBase64Url(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = '';
  for (let i = 0; i < arr.length; i++) {
    bin += String.fromCharCode(arr[i]);
  }
  return btoa(bin).replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function strToBase64Url(str) {
  return bytesToBase64Url(new TextEncoder().encode(str));
}

async function getGoogleAccessToken(sa) {
  const now = Math.floor(Date.now() / 1000);
  const header = strToBase64Url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claim = strToBase64Url(
    JSON.stringify({
      iss: sa.client_email,
      scope: 'https://www.googleapis.com/auth/datastore',
      aud: 'https://oauth2.googleapis.com/token',
      iat: now,
      exp: now + 3600
    })
  );
  const signInput = `${header}.${claim}`;
  const key = await crypto.subtle.importKey(
    'pkcs8',
    pemToArrayBuffer(sa.private_key),
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sigBuf = await crypto.subtle.sign(
    'RSASSA-PKCS1-v1_5',
    key,
    new TextEncoder().encode(signInput)
  );
  const jwt = `${signInput}.${bytesToBase64Url(sigBuf)}`;

  const tokenRes = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
      assertion: jwt
    })
  });
  const tokenData = await tokenRes.json();
  if (!tokenData.access_token) {
    throw new Error('Gagal mendapatkan access_token Google: ' + JSON.stringify(tokenData));
  }
  return tokenData.access_token;
}

function normalizePhoneDigits(raw) {
  const digits = String(raw || '').replace(/[^0-9]/g, '');
  if (!digits) return '';
  if (digits.startsWith('62')) return '0' + digits.slice(2);
  if (digits.startsWith('0')) return digits;
  return digits;
}

function normalize62(raw) {
  const digits = String(raw || '').replace(/[^0-9]/g, '');
  if (!digits) return '';
  if (digits.startsWith('0')) return '62' + digits.slice(1);
  if (digits.startsWith('62')) return digits;
  return '62' + digits;
}

function readNumField(field) {
  if (!field) return 0;
  if (field.integerValue !== undefined) return parseInt(field.integerValue, 10);
  if (field.doubleValue !== undefined) return Math.round(Number(field.doubleValue));
  return 0;
}

function readStrField(field) {
  return (field && field.stringValue) ? field.stringValue : '';
}

function formatRupiah(n) {
  return 'Rp ' + Number(n || 0).toLocaleString('id-ID');
}

function parseNjPulsaReply(message) {
  const msg = String(message || '').trim();
  const isFail = /\b(gagal|failed|salah|gangguan|batal|dibatalkan|refund|close|ditolak|kosong|tidak cukup|tidak valid|terblokir|kadaluarsa|error|tidak dapat|sudah pernah|double|duplikat)\b/i.test(msg);
  const isSuccess = !isFail && /\b(sukses|berhasil|success|terkirim|selesai)\b/i.test(msg);
  const isNjFormat = /(?:^R#|SN\/Ref|S\/N|\bSN\b|\bHrg\b|\bSaldo\b|\bPOIN\b)/i.test(msg);
  const snMatch = msg.match(/(?:SN\/Ref|S\/N|SN|Ref|Token)\s*[:=\-]?\s*([A-Za-z0-9\-]+)/i);
  const sn = snMatch ? snMatch[1].trim() : '';
  const numbers = (msg.match(/(?:\+?62|0)?8[0-9]{7,12}|[0-9]{10,13}/g) || [])
    .map(n => normalizePhoneDigits(n))
    .filter(Boolean);
  return { isSuccess, isFail, isNjFormat, sn, numbers, raw: msg };
}

async function firestoreGetDoc(baseUrl, headers, path) {
  const res = await fetch(`${baseUrl}/documents/${path}`, { headers });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`Firestore GET ${path} error: ${await res.text()}`);
  return res.json();
}

async function firestoreRunQuery(baseUrl, headers, structuredQuery) {
  const res = await fetch(`${baseUrl}/documents:runQuery`, {
    method: 'POST',
    headers: { ...headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({ structuredQuery })
  });
  if (!res.ok) throw new Error(`Firestore runQuery error: ${await res.text()}`);
  const rows = await res.json();
  return Array.isArray(rows) ? rows.filter(r => r.document).map(r => r.document) : [];
}

async function firestoreCommit(baseUrl, headers, writes) {
  const res = await fetch(`${baseUrl}/documents:commit`, {
    method: 'POST',
    headers: { ...headers, 'Content-Type': 'application/json' },
    body: JSON.stringify({ writes })
  });
  if (!res.ok) throw new Error(`Firestore commit error: ${await res.text()}`);
  return res.json();
}

async function writeWebhookLog(baseUrl, docPrefix, headers, info) {
  try {
    await firestoreCommit(baseUrl, headers, [
      {
        update: {
          name: `${docPrefix}/settings/ppobWebhookLog`,
          fields: {
            lastAt: { integerValue: String(Date.now()) },
            lastSender: { stringValue: String(info.sender || '').slice(0, 60) },
            lastMessage: { stringValue: String(info.message || '').slice(0, 300) },
            lastResult: { stringValue: String(info.result || '').slice(0, 200) }
          }
        },
        updateMask: {
          fieldPaths: ['lastAt', 'lastSender', 'lastMessage', 'lastResult']
        }
      }
    ]);
  } catch (_) {}
}

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type'
    }
  });
}

async function parseRequestBody(request) {
  const contentType = (request.headers.get('content-type') || '').toLowerCase();
  if (contentType.includes('multipart/form-data')) {
    const form = await request.formData();
    const obj = {};
    for (const [k, v] of form.entries()) {
      obj[k] = typeof v === 'string' ? v : '';
    }
    return obj;
  }
  const rawText = await request.text();
  if (!rawText) return {};
  try {
    return JSON.parse(rawText);
  } catch (_) {
    try {
      return Object.fromEntries(new URLSearchParams(rawText));
    } catch (__) {
      return {};
    }
  }
}

export default {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') {
      return jsonResponse({ ok: true }, 200);
    }
    if (request.method === 'GET' || request.method === 'HEAD') {
      return jsonResponse({ ok: true, service: 'Toko Modern PPOB Fonnte Webhook v2 (Cloudflare Worker)' }, 200);
    }
    if (request.method !== 'POST') {
      return jsonResponse({ ok: false, error: 'Method not allowed' }, 405);
    }

    try {
      const body = await parseRequestBody(request);
      if (body && (body.action === 'admin-2fa-status' || body.action === 'admin-2fa-verify')) {
        return await handleAdmin2FA(body, env);
      }

      const saRaw = env.FIREBASE_SERVICE_ACCOUNT;
      if (!saRaw) {
        return jsonResponse({ ok: false, error: 'Secret FIREBASE_SERVICE_ACCOUNT belum diatur di Cloudflare Worker.' }, 500);
      }
      const sa = JSON.parse(saRaw);
      const projectId = sa.project_id;
      const accessToken = await getGoogleAccessToken(sa);
      const baseUrl = `https://firestore.googleapis.com/v1/projects/${projectId}/databases/(default)`;
      const docPrefix = `projects/${projectId}/databases/(default)/documents`;
      const headers = { Authorization: `Bearer ${accessToken}` };

      if (body && body.action === 'mp-submit') {
        return await handleMasterPulsaSubmit(body, baseUrl, docPrefix, headers);
      }
      if (body && body.action === 'ewallet-notify') {
        return await handleEwalletNotify(body, baseUrl, docPrefix, headers);
      }
      if (body && body.action === 'digital-app-notify') {
        return await handleDigitalAppNotify(body, baseUrl, docPrefix, headers);
      }
      if (body && body.action === 'admin-event-notify') {
        return await handleAdminEventNotify(body, baseUrl, docPrefix, headers);
      }
      const sender62 = normalize62(body.sender || body.pengirim || '');
      const message = String(body.message || body.pesan || '').trim();
      if (!sender62 || !message) {
        await writeWebhookLog(baseUrl, docPrefix, headers, {
          sender: sender62 || '-',
          message: message || '-',
          result: 'ignored: No sender or message'
        });
        return jsonResponse({ ok: true, ignored: true, reason: 'No sender or message' });
      }

      const gwDoc = await firestoreGetDoc(baseUrl, headers, 'settings/waGateway');
      const configuredCenter = normalize62(readStrField(gwDoc?.fields?.centerNumber) || DEFAULT_CENTER) || DEFAULT_CENTER;

      const parsed = parseNjPulsaReply(message);
      const isFromCenter = sender62 === configuredCenter;
      if (!isFromCenter && !parsed.isNjFormat) {
        const reason = `Sender ${sender62} bukan Center NJ Pulsa (${configuredCenter})`;
        await writeWebhookLog(baseUrl, docPrefix, headers, {
          sender: sender62,
          message,
          result: `ignored: ${reason}`
        });
        return jsonResponse({ ok: true, ignored: true, reason });
      }

      if (!parsed.isSuccess && !parsed.isFail) {
        await writeWebhookLog(baseUrl, docPrefix, headers, {
          sender: sender62,
          message,
          result: 'ignored: Pesan bukan status Sukses/Gagal'
        });
        return jsonResponse({ ok: true, ignored: true, reason: 'Pesan bukan status Sukses/Gagal', message });
      }

      const pendingDocs = await firestoreRunQuery(baseUrl, headers, {
        from: [{ collectionId: 'ppobOrders' }],
        where: {
          fieldFilter: {
            field: { fieldPath: 'status' },
            op: 'EQUAL',
            value: { stringValue: 'Pending' }
          }
        },
        limit: 50
      });

      if (pendingDocs.length === 0) {
        const mpRes = await tryMatchAndCompleteMpOrder(parsed, message, sender62, baseUrl, docPrefix, headers);
        if (mpRes) return mpRes;
        await writeWebhookLog(baseUrl, docPrefix, headers, {
          sender: sender62,
          message,
          result: 'matched:false (Tidak ada pesanan PPOB/MP Pending)'
        });
        return jsonResponse({ ok: true, matched: false, reason: 'Tidak ada pesanan PPOB/MP Pending' });
      }

      pendingDocs.sort((a, b) => readNumField(a.fields?.createdAt) - readNumField(b.fields?.createdAt));

      const msgUpper = message.toUpperCase();
      const matchedDoc = pendingDocs.find(doc => {
        const targetNorm = normalizePhoneDigits(readStrField(doc.fields?.targetNumber));
        if (targetNorm && parsed.numbers.includes(targetNorm)) return true;
        const waCode = readStrField(doc.fields?.waCode).split('.')[0].toUpperCase();
        if (waCode && targetNorm && msgUpper.includes(waCode) && message.includes(targetNorm.slice(-6))) return true;
        return false;
      });

      if (!matchedDoc) {
        const mpRes = await tryMatchAndCompleteMpOrder(parsed, message, sender62, baseUrl, docPrefix, headers);
        if (mpRes) return mpRes;
        await writeWebhookLog(baseUrl, docPrefix, headers, {
          sender: sender62,
          message,
          result: `matched:false (Nomor ${parsed.numbers.join(',')} tidak cocok order Pending)`
        });
        return jsonResponse({
          ok: true,
          matched: false,
          reason: 'Nomor tujuan pada balasan WA tidak cocok dengan order Pending mana pun',
          numbers: parsed.numbers
        });
      }

      const orderName = matchedDoc.name;
      const f = matchedDoc.fields || {};
      const orderType = readStrField(f.type);
      const productName = readStrField(f.productName) || (orderType === 'pln' ? 'Token PLN' : (orderType === 'data' ? 'Paket Data' : 'Pulsa'));
      const targetNumber = readStrField(f.targetNumber);
      const userId = readStrField(f.userId);
      const sellPrice = readNumField(f.harga);
      const modalPrice = readNumField(f.modalPrice);
      const komisiPerChain = f.komisiPerChain !== undefined ? readNumField(f.komisiPerChain) : DEFAULT_PPOB_COMMISSION;
      const nowMs = Date.now();

      if (parsed.isFail) {
        const replyMessage = `Transaksi ${productName} ke ${targetNumber} Gagal. Saldo Anda tidak terpotong.`;
        await firestoreCommit(baseUrl, headers, [
          {
            update: {
              name: orderName,
              fields: {
                status: { stringValue: 'Gagal' },
                replyMessage: { stringValue: replyMessage },
                completedAt: { integerValue: String(nowMs) },
                autoCompletedBy: { stringValue: 'fonnte-webhook' }
              }
            },
            updateMask: {
              fieldPaths: ['status', 'replyMessage', 'completedAt', 'autoCompletedBy']
            }
          }
        ]);
        await writeWebhookLog(baseUrl, docPrefix, headers, {
          sender: sender62,
          message,
          result: `AUTO GAGAL: ${productName} (${targetNumber})`
        });
        return jsonResponse({ ok: true, matched: true, status: 'Gagal', orderId: orderName.split('/').pop() });
      }

      const userDoc = await firestoreGetDoc(baseUrl, headers, `users/${userId}`);
      if (!userDoc) {
        await writeWebhookLog(baseUrl, docPrefix, headers, {
          sender: sender62,
          message,
          result: `error: User ${userId} tidak ditemukan`
        });
        return jsonResponse({ ok: false, error: `User ${userId} tidak ditemukan` });
      }
      const currentSaldo = readNumField(userDoc.fields?.saldoUtama);
      if (currentSaldo < sellPrice) {
        await writeWebhookLog(baseUrl, docPrefix, headers, {
          sender: sender62,
          message,
          result: `error: Saldo user tidak cukup (${currentSaldo} < ${sellPrice})`
        });
        return jsonResponse({ ok: false, error: `Saldo user ${userId} tidak cukup (${currentSaldo} < ${sellPrice})` });
      }

      const allUserDocs = await firestoreRunQuery(baseUrl, headers, {
        from: [{ collectionId: 'users' }],
        limit: 5000
      });
      const userMap = new Map();
      for (const u of allUserDocs) {
        const uid = u.name.split('/').pop();
        userMap.set(uid, u);
      }

      let currId = readStrField(userDoc.fields?.parentId) || ADMIN_ID;
      let memberKomisiPaid = 0;
      let adminKomisiRef = 0;
      const komisiRecipients = [];
      const writes = [];

      writes.push({
        update: {
          name: `${docPrefix}/users/${userId}`,
          fields: { lastShoppedAt: { integerValue: String(nowMs) } }
        },
        updateMask: { fieldPaths: ['lastShoppedAt'] },
        updateTransforms: [
          { fieldPath: 'saldoUtama', increment: { integerValue: String(-sellPrice) } },
          { fieldPath: 'totalItemsBought', increment: { integerValue: '1' } }
        ]
      });

      for (let depth = 1; depth <= 7 && currId && komisiPerChain > 0; depth++) {
        if (currId === ADMIN_ID) {
          adminKomisiRef += komisiPerChain;
          break;
        }
        const uplineDoc = userMap.get(currId);
        if (!uplineDoc) break;
        const uplineName = readStrField(uplineDoc.fields?.name) || 'Afiliator';
        writes.push({
          transform: {
            document: `${docPrefix}/users/${currId}`,
            fieldTransforms: [
              { fieldPath: 'komisiReferral', increment: { integerValue: String(komisiPerChain) } }
            ]
          }
        });
        memberKomisiPaid += komisiPerChain;
        komisiRecipients.push({
          mapValue: {
            fields: {
              userId: { stringValue: currId },
              userName: { stringValue: uplineName },
              amount: { integerValue: String(komisiPerChain) },
              chain: { integerValue: String(depth) }
            }
          }
        });
        currId = readStrField(uplineDoc.fields?.parentId) || ADMIN_ID;
      }

      const totalKomisiDistributed = memberKomisiPaid + adminKomisiRef;
      const keuntunganBersih = sellPrice - modalPrice - totalKomisiDistributed;

      writes.push({
        transform: {
          document: `${docPrefix}/settings/adminSaldo`,
          fieldTransforms: [
            { fieldPath: 'saldo', increment: { integerValue: String(keuntunganBersih) } },
            { fieldPath: 'komisiReferral', increment: { integerValue: String(adminKomisiRef) } }
          ]
        }
      });

      const snPart = parsed.sn ? ` SN/Token: ${parsed.sn}` : '';
      const replyMessage = `Transaksi ${productName} Harga ${formatRupiah(sellPrice)} ke ${targetNumber} Telah berhasil. Saldo otomatis berkurang ${formatRupiah(sellPrice)}.${snPart}`;

      writes.push({
        update: {
          name: orderName,
          fields: {
            status: { stringValue: 'Berhasil' },
            replyMessage: { stringValue: replyMessage },
            komisiRecipients: { arrayValue: { values: komisiRecipients } },
            totalKomisiDistributed: { integerValue: String(totalKomisiDistributed) },
            keuntunganBersih: { integerValue: String(keuntunganBersih) },
            completedAt: { integerValue: String(nowMs) },
            autoCompletedBy: { stringValue: 'fonnte-webhook' }
          }
        },
        updateMask: {
          fieldPaths: [
            'status',
            'replyMessage',
            'komisiRecipients',
            'totalKomisiDistributed',
            'keuntunganBersih',
            'completedAt',
            'autoCompletedBy'
          ]
        }
      });

      await firestoreCommit(baseUrl, headers, writes);
      await writeWebhookLog(baseUrl, docPrefix, headers, {
        sender: sender62,
        message,
        result: `AUTO BERHASIL: ${productName} (${targetNumber})`
      });

      return jsonResponse({
        ok: true,
        matched: true,
        status: 'Berhasil',
        orderId: orderName.split('/').pop(),
        targetNumber,
        sn: parsed.sn || null,
        keuntunganBersih,
        totalKomisiDistributed
      });
    } catch (err) {
      console.error('cloudflare-ppob-worker error:', err);
      return jsonResponse({ ok: false, error: err.message }, 500);
    }
  },

  async scheduled(event, env, ctx) {
    ctx.waitUntil(runDailyMotivasiCron(env));
  }
};

function getTodayWibDateStr() {
  const nowWib = new Date(Date.now() + 7 * 60 * 60 * 1000);
  const y = nowWib.getUTCFullYear();
  const m = String(nowWib.getUTCMonth() + 1).padStart(2, '0');
  const d = String(nowWib.getUTCDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

function readBoolField(field, fallback = false) {
  if (!field) return fallback;
  if (typeof field.booleanValue === 'boolean') return field.booleanValue;
  return fallback;
}

function readStrArrayField(field) {
  const vals = field?.arrayValue?.values;
  if (!Array.isArray(vals)) return [];
  return vals.map(v => String(v?.stringValue || '').trim()).filter(Boolean);
}

function sanitizeFonnteVar(text, fallback) {
  const cleaned = String(text || '').replace(/[|,\r\n]+/g, ' ').trim();
  return cleaned || fallback;
}

async function runDailyMotivasiCron(env) {
  try {
    if (!env.FIREBASE_SERVICE_ACCOUNT) {
      console.warn('Motivasi cron skipped: FIREBASE_SERVICE_ACCOUNT missing');
      return;
    }
    const sa = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT);
    const projectId = sa.project_id || 'qmc-baru';
    const accessToken = await getGoogleAccessToken(sa);
    const baseUrl = `https://firestore.googleapis.com/v1/projects/${projectId}/databases/(default)`;
    const docPrefix = `projects/${projectId}/databases/(default)/documents`;
    const headers = {
      Authorization: `Bearer ${accessToken}`,
      'Content-Type': 'application/json'
    };

    const [gwDoc, motDoc] = await Promise.all([
      firestoreGetDoc(baseUrl, headers, 'settings/waGateway'),
      firestoreGetDoc(baseUrl, headers, 'settings/waMotivasi')
    ]);

    const fonnteToken = readStrField(gwDoc?.fields?.fonnteToken).trim();
    if (!fonnteToken) {
      console.log('Motivasi cron skipped: Fonnte token not configured');
      return;
    }
    if (!motDoc || !readBoolField(motDoc.fields?.enabled, false)) {
      console.log('Motivasi cron skipped: waMotivasi disabled');
      return;
    }

    const quotes = readStrArrayField(motDoc.fields?.quotes);
    if (quotes.length === 0) {
      console.log('Motivasi cron skipped: quotes array empty');
      return;
    }

    const todayWib = getTodayWibDateStr();
    const lastSentDateWib = readStrField(motDoc.fields?.lastSentDateWib);
    if (lastSentDateWib === todayWib) {
      console.log(`Motivasi cron skipped: already sent for ${todayWib}`);
      return;
    }

    const lastIndex = readNumField(motDoc.fields?.lastIndex);
    const nextIndex = ((lastIndex >= 0 ? lastIndex : -1) + 1) % quotes.length;
    const quoteText = quotes[nextIndex];
    const delayRange = readStrField(motDoc.fields?.delayRange) || '10-25';
    const footerText = readStrField(motDoc.fields?.footerText) || 'TOKO MODERN AFILIATTE';

    const allUserDocs = await firestoreRunQuery(baseUrl, headers, {
      from: [{ collectionId: 'users' }],
      limit: 5000
    });

    const greetings = [
      'Selamat pagi',
      'Salam hangat',
      'Semangat pagi',
      'Halo',
      'Semoga harimu berkah'
    ];
    const blockedPhonesList = readStrArrayField(motDoc.fields?.blockedPhones);
    const blockedPhones = new Set(blockedPhonesList.map(p => normalize62(p)).filter(Boolean));
    const seenPhones = new Set();
    const recipients = [];

    for (const u of allUserDocs) {
      const f = u.fields || {};
      if (readBoolField(f.waMotivasiOptOut, false)) continue;
      if (readBoolField(f.deleted, false) || readBoolField(f.isDeleted, false) || readBoolField(f.blocked, false)) continue;
      if (f.active !== undefined && !readBoolField(f.active, true)) continue;
      const uStatus = readStrField(f.status).trim().toLowerCase();
      if (['deleted','inactive','nonaktif','banned','blocked','hapus'].includes(uStatus)) continue;
      const phone = normalize62(readStrField(f.phone));
      if (!phone || phone.length < 10 || !phone.startsWith('628')) continue;
      if (blockedPhones.has(phone)) continue;
      if (seenPhones.has(phone)) continue;
      seenPhones.add(phone);
      const rawName = readStrField(f.name) || 'Mitra';
      const firstName = sanitizeFonnteVar(rawName.split(/\s+/)[0], 'Mitra');
      const greeting = greetings[recipients.length % greetings.length];
      recipients.push(`${phone}|${firstName}|${greeting}`);
    }

    if (recipients.length === 0) {
      console.log('Motivasi cron skipped: 0 valid user phone numbers');
      return;
    }

    const messageTemplate = `{var1} Kak {name} 🌟\n\n"${quoteText}"\n\n— ${footerText}`;
    const BATCH_SIZE = 40;
    let batchesOk = 0;
    let lastApiMsg = '';

    for (let i = 0; i < recipients.length; i += BATCH_SIZE) {
      const chunk = recipients.slice(i, i + BATCH_SIZE);
      const form = new URLSearchParams();
      form.append('target', chunk.join(','));
      form.append('message', messageTemplate);
      form.append('delay', delayRange);
      form.append('countryCode', '62');

      const res = await fetch('https://api.fonnte.com/send', {
        method: 'POST',
        headers: { Authorization: fonnteToken },
        body: form
      });
      const resJson = await res.json().catch(() => ({}));
      if (res.ok && resJson.status !== false) batchesOk++;
      lastApiMsg = resJson.detail || resJson.reason || (res.ok ? 'OK' : `HTTP ${res.status}`);
    }

    await firestoreCommit(baseUrl, headers, [
      {
        update: {
          name: `${docPrefix}/settings/waMotivasi`,
          fields: {
            lastIndex: { integerValue: String(nextIndex) },
            lastSentDateWib: { stringValue: todayWib },
            lastSentAt: { integerValue: String(Date.now()) },
            lastSentCount: { integerValue: String(recipients.length) },
            lastQuotePreview: { stringValue: quoteText.slice(0, 140) },
            lastResult: { stringValue: `Terkirim ${batchesOk}/${Math.ceil(recipients.length / BATCH_SIZE)} batch (${recipients.length} user) • ${lastApiMsg}` }
          }
        },
        updateMask: {
          fieldPaths: [
            'lastIndex',
            'lastSentDateWib',
            'lastSentAt',
            'lastSentCount',
            'lastQuotePreview',
            'lastResult'
          ]
        }
      }
    ]);
    console.log(`Motivasi cron done: ${recipients.length} users, quote #${nextIndex + 1}`);
  } catch (err) {
    console.error('runDailyMotivasiCron error:', err);
  }
}


function getStartOfTodayWibMsWorker() {
  const wibOffset = 7 * 60 * 60 * 1000;
  const nowWib = new Date(Date.now() + wibOffset);
  const startWibUtc = Date.UTC(nowWib.getUTCFullYear(), nowWib.getUTCMonth(), nowWib.getUTCDate(), 0, 0, 0, 0);
  return startWibUtc - wibOffset;
}

function normPhone08(raw) {
  let d = String(raw || '').replace(/[^0-9]/g, '');
  if (!d) return '';
  if (d.startsWith('62')) d = '0' + d.slice(2);
  else if (!d.startsWith('0') && d.startsWith('8')) d = '0' + d;
  return d;
}

async function handleMasterPulsaSubmit(body, baseUrl, docPrefix, headers) {
  try {
    const orderId = String(body.orderId || '').trim();
    if (!orderId) return jsonResponse({ ok: false, error: 'orderId wajib diisi' }, 400);

    const orderDoc = await firestoreGetDoc(baseUrl, headers, `mpOrders/${orderId}`);
    if (!orderDoc) return jsonResponse({ ok: false, error: 'Order Master Pulsa tidak ditemukan' }, 404);
    const f = orderDoc.fields || {};
    if (readStrField(f.status) !== 'Pending') {
      return jsonResponse({ ok: false, error: 'Order sudah diproses sebelumnya' }, 400);
    }

    const userId = readStrField(f.userId);
    const productId = readStrField(f.productId);
    const orderType = readStrField(f.type) || 'pulsa';
    const targetNumber = readStrField(f.targetNumber);
    const waCode = readStrField(f.waCode);

    const [userDoc, prodDoc, gwDoc] = await Promise.all([
      firestoreGetDoc(baseUrl, headers, `mpUsers/${userId}`),
      firestoreGetDoc(baseUrl, headers, `ppobProducts/${productId}`),
      firestoreGetDoc(baseUrl, headers, 'settings/waGateway')
    ]);

    if (!userDoc) return jsonResponse({ ok: false, error: 'Akun Master/Agen tidak ditemukan' }, 404);
    if (readStrField(userDoc.fields?.status) !== 'approved') {
      return jsonResponse({ ok: false, error: 'Akun belum aktif atau diblokir' }, 403);
    }
    if (!prodDoc) return jsonResponse({ ok: false, error: 'Produk PPOB tidak ditemukan' }, 404);

    const userRole = readStrField(userDoc.fields?.role) || 'master';
    const depositSaldo = readNumField(userDoc.fields?.depositSaldo);
    const modalPrice = readNumField(prodDoc.fields?.modalPrice);
    const systemFee = 100;
    let masterMarkup = 0;
    if (userRole === 'agen') {
      masterMarkup = Math.min(200, Math.max(0, readNumField(userDoc.fields?.markup)));
    }
    const totalCharge = modalPrice + systemFee + masterMarkup;

    if (depositSaldo < totalCharge) {
      await firestoreCommit(baseUrl, headers, [{
        update: {
          name: `${docPrefix}/mpOrders/${orderId}`,
          fields: {
            status: { stringValue: 'Gagal' },
            replyMessage: { stringValue: `Saldo deposit tidak cukup (butuh Rp ${totalCharge.toLocaleString('id-ID')})` },
            completedAt: { integerValue: String(Date.now()) }
          }
        },
        updateMask: { fieldPaths: ['status', 'replyMessage', 'completedAt'] }
      }]);
      return jsonResponse({ ok: false, error: `Saldo deposit tidak cukup (butuh Rp ${totalCharge.toLocaleString('id-ID')})` }, 400);
    }

    // Global same-day WIB anti-duplicate check across ppobOrders AND mpOrders for pulsa/data
    if (orderType === 'pulsa' || orderType === 'data') {
      const startMs = getStartOfTodayWibMsWorker();
      const normTarget = normPhone08(targetNumber);
      const [todayPpob, todayMp] = await Promise.all([
        firestoreRunQuery(baseUrl, headers, {
          from: [{ collectionId: 'ppobOrders' }],
          where: { fieldFilter: { field: { fieldPath: 'createdAt' }, op: 'GREATER_THAN_OR_EQUAL', value: { integerValue: String(startMs) } } },
          limit: 500
        }),
        firestoreRunQuery(baseUrl, headers, {
          from: [{ collectionId: 'mpOrders' }],
          where: { fieldFilter: { field: { fieldPath: 'createdAt' }, op: 'GREATER_THAN_OR_EQUAL', value: { integerValue: String(startMs) } } },
          limit: 500
        })
      ]);
      const combined = [...todayPpob, ...todayMp];
      const dup = combined.find(d => {
        const oid = d.name.split('/').pop();
        if (oid === orderId) return false;
        const df = d.fields || {};
        if ((readStrField(df.status) || 'Pending') === 'Gagal') return false;
        const dType = readStrField(df.type) || 'pulsa';
        if (dType !== orderType) return false;
        if (normPhone08(readStrField(df.targetNumber)) !== normTarget) return false;
        if (readStrField(df.productId) === productId) return true;
        return false;
      });
      if (dup) {
        await firestoreCommit(baseUrl, headers, [{
          update: {
            name: `${docPrefix}/mpOrders/${orderId}`,
            fields: {
              status: { stringValue: 'Gagal' },
              replyMessage: { stringValue: 'Ditolak (Aturan NJ Pulsa): Nomor & nominal sama sudah ada transaksi hari ini.' },
              completedAt: { integerValue: String(Date.now()) }
            }
          },
          updateMask: { fieldPaths: ['status', 'replyMessage', 'completedAt'] }
        }]);
        return jsonResponse({ ok: false, error: 'Ditolak: Nomor dan nominal sama sudah ada transaksi hari ini (aturan NJ Pulsa).' }, 409);
      }
    }

    const fonnteToken = readStrField(gwDoc?.fields?.fonnteToken).trim();
    const centerNumber = normalize62(readStrField(gwDoc?.fields?.centerNumber) || DEFAULT_CENTER) || DEFAULT_CENTER;
    if (!fonnteToken) {
      return jsonResponse({ ok: false, error: 'Gateway pengiriman belum diatur Admin Toko Modern.' }, 503);
    }

    const form = new URLSearchParams();
    form.append('target', centerNumber);
    form.append('message', waCode);
    form.append('countryCode', '62');
    const fRes = await fetch('https://api.fonnte.com/send', {
      method: 'POST',
      headers: { Authorization: fonnteToken },
      body: form
    });
    const fJson = await fRes.json().catch(() => ({}));
    const sentOk = !!(fRes.ok && fJson.status !== false);

    await firestoreCommit(baseUrl, headers, [{
      update: {
        name: `${docPrefix}/mpOrders/${orderId}`,
        fields: {
          fonnteSent: { booleanValue: sentOk },
          fonnteStatusText: { stringValue: sentOk ? 'Diproses otomatis oleh sistem' : (fJson.reason || 'Gagal kirim ke center') },
          modalPrice: { integerValue: String(modalPrice) },
          systemFee: { integerValue: String(systemFee) },
          masterMarkup: { integerValue: String(masterMarkup) },
          totalCharge: { integerValue: String(totalCharge) }
        }
      },
      updateMask: { fieldPaths: ['fonnteSent', 'fonnteStatusText', 'modalPrice', 'systemFee', 'masterMarkup', 'totalCharge'] }
    }]);

    if (!sentOk) {
      return jsonResponse({ ok: false, error: fJson.reason || 'Gagal meneruskan pesanan ke server.' }, 502);
    }
    return jsonResponse({ ok: true, orderId, status: 'Pending', message: 'Transaksi sedang diproses.' });
  } catch (err) {
    console.error('handleMasterPulsaSubmit error:', err);
    return jsonResponse({ ok: false, error: err.message }, 500);
  }
}

async function tryMatchAndCompleteMpOrder(parsed, message, sender62, baseUrl, docPrefix, headers) {
  const pendingDocs = await firestoreRunQuery(baseUrl, headers, {
    from: [{ collectionId: 'mpOrders' }],
    where: {
      fieldFilter: {
        field: { fieldPath: 'status' },
        op: 'EQUAL',
        value: { stringValue: 'Pending' }
      }
    },
    limit: 50
  });
  if (pendingDocs.length === 0) return null;
  pendingDocs.sort((a, b) => readNumField(a.fields?.createdAt) - readNumField(b.fields?.createdAt));

  const msgUpper = message.toUpperCase();
  const matchedDoc = pendingDocs.find(doc => {
    const targetNorm = normalizePhoneDigits(readStrField(doc.fields?.targetNumber));
    if (targetNorm && parsed.numbers.includes(targetNorm)) return true;
    const waCode = readStrField(doc.fields?.waCode).split('.')[0].toUpperCase();
    if (waCode && targetNorm && msgUpper.includes(waCode) && message.includes(targetNorm.slice(-6))) return true;
    return false;
  });
  if (!matchedDoc) return null;

  const orderName = matchedDoc.name;
  const f = matchedDoc.fields || {};
  const productName = readStrField(f.productName) || 'Produk PPOB';
  const targetNumber = readStrField(f.targetNumber);
  const userId = readStrField(f.userId);
  const userRole = readStrField(f.userRole) || 'master';
  const userBrandRaw = readStrField(f.userBrand).trim() || readStrField(f.userName).trim() || 'MASTER PULSA';
  const masterId = readStrField(f.masterId);
  const totalCharge = readNumField(f.totalCharge);
  const systemFee = f.systemFee !== undefined ? readNumField(f.systemFee) : 100;
  const masterMarkup = readNumField(f.masterMarkup);
  const nowMs = Date.now();

  if (parsed.isFail) {
    const replyMessage = `[${userBrandRaw}] Transaksi ${productName} ke ${targetNumber} Gagal. Saldo deposit tidak terpotong.`;
    await firestoreCommit(baseUrl, headers, [{
      update: {
        name: orderName,
        fields: {
          status: { stringValue: 'Gagal' },
          replyMessage: { stringValue: replyMessage },
          completedAt: { integerValue: String(nowMs) },
          autoCompletedBy: { stringValue: 'fonnte-webhook' }
        }
      },
      updateMask: { fieldPaths: ['status', 'replyMessage', 'completedAt', 'autoCompletedBy'] }
    }]);
    await writeWebhookLog(baseUrl, docPrefix, headers, {
      sender: sender62,
      message,
      result: `MP [${userBrandRaw}] GAGAL: ${productName} (${targetNumber})`
    });
    return jsonResponse({ ok: true, matched: true, collection: 'mpOrders', status: 'Gagal' });
  }

  const buyerDoc = await firestoreGetDoc(baseUrl, headers, `mpUsers/${userId}`);
  if (!buyerDoc) return jsonResponse({ ok: false, error: `mpUsers/${userId} tidak ditemukan` });
  const currentDeposit = readNumField(buyerDoc.fields?.depositSaldo);
  if (currentDeposit < totalCharge) {
    return jsonResponse({ ok: false, error: `Saldo deposit tidak cukup (${currentDeposit} < ${totalCharge})` });
  }

  const writes = [
    {
      transform: {
        document: `${docPrefix}/mpUsers/${userId}`,
        fieldTransforms: [
          { fieldPath: 'depositSaldo', increment: { integerValue: String(-totalCharge) } }
        ]
      }
    },
    {
      transform: {
        document: `${docPrefix}/settings/adminSaldo`,
        fieldTransforms: [
          { fieldPath: 'saldo', increment: { integerValue: String(systemFee) } }
        ]
      }
    }
  ];

  if (userRole === 'agen' && masterId && masterMarkup > 0) {
    writes.push({
      transform: {
        document: `${docPrefix}/mpUsers/${masterId}`,
        fieldTransforms: [
          { fieldPath: 'labaMarkup', increment: { integerValue: String(masterMarkup) } }
        ]
      }
    });
  }

  const snPart = parsed.sn ? ` SN/Token: ${parsed.sn}` : '';
  const brandName = readStrField(buyerDoc.fields?.brandName).trim() || userBrandRaw;
  const replyMessage = `[${brandName}] Transaksi ${productName} ke ${targetNumber} Berhasil. Saldo deposit terpotong ${formatRupiah(totalCharge)}.${snPart} — Terima kasih telah bertransaksi di ${brandName}.`;

  writes.push({
    update: {
      name: orderName,
      fields: {
        status: { stringValue: 'Berhasil' },
        replyMessage: { stringValue: replyMessage },
        completedAt: { integerValue: String(nowMs) },
        autoCompletedBy: { stringValue: 'fonnte-webhook' }
      }
    },
    updateMask: { fieldPaths: ['status', 'replyMessage', 'completedAt', 'autoCompletedBy'] }
  });

  await firestoreCommit(baseUrl, headers, writes);
  await writeWebhookLog(baseUrl, docPrefix, headers, {
    sender: sender62,
    message,
    result: `MP [${brandName}] BERHASIL: ${productName} (${targetNumber}) | Fee Rp ${systemFee}`
  });

  return jsonResponse({
    ok: true,
    matched: true,
    collection: 'mpOrders',
    status: 'Berhasil',
    orderId: orderName.split('/').pop(),
    systemFee,
    masterMarkup
  });
}

// ==================== ADMIN 2FA (TOTP / GOOGLE AUTHENTICATOR) ====================
function base32ToBytes(base32) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = String(base32 || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
  let bits = '';
  for (let i = 0; i < clean.length; i++) {
    const val = alphabet.indexOf(clean[i]);
    if (val === -1) continue;
    bits += val.toString(2).padStart(5, '0');
  }
  const bytes = new Uint8Array(Math.floor(bits.length / 8));
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
  }
  return bytes;
}

async function generateTotpCode(secretBase32, counter) {
  const keyBytes = base32ToBytes(secretBase32);
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-1' },
    false,
    ['sign']
  );
  const buf = new ArrayBuffer(8);
  const view = new DataView(buf);
  view.setUint32(0, Math.floor(counter / 0x100000000), false);
  view.setUint32(4, counter >>> 0, false);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', cryptoKey, buf));
  const offset = sig[sig.length - 1] & 0x0f;
  const binCode =
    ((sig[offset] & 0x7f) << 24) |
    ((sig[offset + 1] & 0xff) << 16) |
    ((sig[offset + 2] & 0xff) << 8) |
    (sig[offset + 3] & 0xff);
  return String(binCode % 1000000).padStart(6, '0');
}

async function handleAdmin2FA(body, env) {
  const secret = String(env.ADMIN_TOTP_SECRET || '').trim().toUpperCase().replace(/[^A-Z2-7]/g, '');
  if (body.action === 'admin-2fa-status') {
    return jsonResponse({ ok: true, enabled: secret.length >= 16 }, 200);
  }
  if (secret.length < 16) {
    return jsonResponse({ ok: true, enabled: false, verified: true }, 200);
  }
  const code = String(body.code || '').replace(/[^0-9]/g, '');
  if (code.length !== 6) {
    return jsonResponse({ ok: false, verified: false, error: 'Masukkan 6 digit angka dari Google Authenticator.' }, 400);
  }
  const nowCounter = Math.floor(Date.now() / 1000 / 30);
  for (const offset of [-1, 0, 1]) {
    const expected = await generateTotpCode(secret, nowCounter + offset);
    if (expected === code) {
      return jsonResponse({ ok: true, enabled: true, verified: true }, 200);
    }
  }
  return jsonResponse({ ok: false, enabled: true, verified: false, error: 'Kode Google Authenticator salah atau sudah kedaluwarsa.' }, 401);
}

async function sendFonnteTextWorker(fonnteToken, target, message) {
  const form = new URLSearchParams();
  form.append('target', target);
  form.append('message', message);
  form.append('countryCode', '62');
  const res = await fetch('https://api.fonnte.com/send', {
    method: 'POST',
    headers: { Authorization: fonnteToken },
    body: form
  });
  const json = await res.json().catch(() => ({}));
  return !!(res.ok && json.status !== false);
}


async function handleDigitalAppNotify(body, baseUrl, docPrefix, headers) {
  try {
    const orderId = String(body.orderId || '').trim();
    if (!orderId) return jsonResponse({ ok: false, error: 'orderId wajib diisi.' }, 400);

    const [orderDoc, gwDoc] = await Promise.all([
      firestoreGetDoc(baseUrl, headers, `orders/${orderId}`),
      firestoreGetDoc(baseUrl, headers, 'settings/waGateway')
    ]);
    if (!orderDoc || !orderDoc.fields) {
      return jsonResponse({ ok: false, error: 'Order tidak ditemukan.' }, 404);
    }

    const fonnteToken = readStrField(gwDoc?.fields?.fonnteToken).trim();
    if (!fonnteToken) {
      return jsonResponse({ ok: false, error: 'Token Fonnte belum diatur di Admin.' }, 500);
    }

    const f = orderDoc.fields;
    const source = readStrField(f.source) || 'toko_modern';
    const brandName = readStrField(f.brandName) || (source === 'master_pulsa_app' ? 'MASTER PULSA' : 'TOKO MODERN AFFILIATE');
    const userId = readStrField(f.userId) || '';
    const userName = readStrField(f.userName) || 'Pelanggan';
    let userPhone = normalize62(readStrField(f.userPhone) || '');

    if (!userPhone && userId) {
      const userDoc = await firestoreGetDoc(baseUrl, headers, `users/${userId}`);
      if (userDoc?.fields) {
        userPhone = normalize62(readStrField(userDoc.fields.phone) || '');
      }
    }

    // Ekstrak daftar item digital + link + kode akses
    const lines = [];
    if (source === 'master_pulsa_app') {
      const pName = readStrField(f.productName) || 'Aplikasi';
      const pLink = readStrField(f.productLink) || '';
      const aCode = readStrField(f.accessCode) || '';
      if (pLink || aCode) {
        lines.push(`📱 *${pName}*`);
        if (aCode) lines.push(`🔑 Kode Akses: *${aCode}*`);
        if (pLink) lines.push(`🔗 Link Akses: ${pLink}`);
      }
    } else {
      const dcVals = f.deliveredCodes?.arrayValue?.values || [];
      for (const entry of dcVals) {
        const mf = entry?.mapValue?.fields || {};
        const pName = readStrField(mf.productName) || 'Aplikasi';
        const pLink = readStrField(mf.link) || '';
        const codesArr = (mf.codes?.arrayValue?.values || []).map(v => v.stringValue || '').filter(Boolean);
        lines.push(`📱 *${pName}*`);
        if (codesArr.length > 0) lines.push(`🔑 Kode Akses: *${codesArr.join(', ')}*`);
        if (pLink) lines.push(`🔗 Link Akses: ${pLink}`);
        lines.push('');
      }
      // Fallback: jika tidak ada deliveredCodes tapi ada items dengan link
      if (lines.length === 0) {
        const itemVals = f.items?.arrayValue?.values || [];
        for (const it of itemVals) {
          const imf = it?.mapValue?.fields || {};
          const pName = readStrField(imf.name) || 'Produk';
          const pLink = readStrField(imf.link) || '';
          if (pLink) {
            lines.push(`📱 *${pName}*`);
            lines.push(`🔗 Link Akses: ${pLink}`);
            lines.push('');
          }
        }
      }
    }

    if (lines.length === 0) {
      return jsonResponse({ ok: true, skipped: true, reason: 'Tidak ada link atau kode akses pada order ini.' }, 200);
    }

    const total = readNumField(f.total) || readNumField(f.depositPaid) || 0;
    const buyerMsg = [
      `✅ *TRANSAKSI BERHASIL - ${brandName}*`,
      ``,
      `Halo *${userName}*, terima kasih telah berbelanja! Berikut detail akses aplikasi Anda:`,
      `────────────────`,
      ...lines,
      `────────────────`,
      `💰 Total: *${formatRupiah(total)}*`,
      `🆔 ID Order: ${orderId}`,
      ``,
      `Simpan pesan ini baik-baik. Jika ada kendala akses, balas pesan ini atau hubungi Admin.`
    ].join('\n').replace(/\n{3,}/g, '\n\n');

    let buyerSent = false;
    if (userPhone) {
      buyerSent = await sendFonnteTextWorker(fonnteToken, userPhone, buyerMsg);
    }

    const adminMsg = [
      `🔔 *ORDER APLIKASI DIGITAL (AUTO-WA)*`,
      `Sumber: *${source === 'master_pulsa_app' ? 'MASTER PULSA' : 'TOKO MODERN'}*`,
      `Pembeli: *${userName}* (${userPhone || '-'})`,
      `Total: *${formatRupiah(total)}*`,
      `────────────────`,
      ...lines,
      `────────────────`,
      `Status Auto-WA ke Pembeli: *${buyerSent ? 'TERKIRIM ✅' : 'GAGAL ❌'}*`,
      `ID Order: ${orderId}`
    ].join('\n').replace(/\n{3,}/g, '\n\n');

    const adminSent = await sendFonnteTextWorker(fonnteToken, ADMIN_WA, adminMsg);

    await firestoreCommit(baseUrl, headers, [{
      update: {
        name: `${docPrefix}/orders/${orderId}`,
        fields: {
          waBuyerSent: { booleanValue: buyerSent },
          waBuyerSentAt: { integerValue: String(Date.now()) },
          waAdminNotified: { booleanValue: adminSent }
        }
      },
      updateMask: { fieldPaths: ['waBuyerSent', 'waBuyerSentAt', 'waAdminNotified'] }
    }]);

    return jsonResponse({ ok: true, buyerSent, adminSent, userPhone }, 200);
  } catch (err) {
    return jsonResponse({ ok: false, error: err.message || 'Gagal kirim WA aplikasi digital.' }, 500);
  }
}


async function handleAdminEventNotify(body, baseUrl, docPrefix, headers) {
  try {
    const title = String(body.title || 'NOTIFIKASI ADMIN').trim().slice(0, 120);
    const details = String(body.details || '').trim().slice(0, 1200);
    const source = String(body.source || 'TOKO MODERN AFFILIATE').trim().slice(0, 80);
    if (!details) return jsonResponse({ ok: false, error: 'details wajib diisi.' }, 400);

    const gwDoc = await firestoreGetDoc(baseUrl, headers, 'settings/waGateway');
    const fonnteToken = readStrField(gwDoc?.fields?.fonnteToken).trim();
    if (!fonnteToken) {
      return jsonResponse({ ok: false, error: 'Token Fonnte belum diatur di Admin.' }, 500);
    }

    const msg = [
      `🔔 *${title}*`,
      `Sumber: *${source}*`,
      `────────────────`,
      details,
      `────────────────`,
      `🕒 ${new Date().toLocaleString('id-ID', { timeZone: 'Asia/Jakarta' })} WIB`,
      `⚡ Notifikasi ini aktif otomatis meski Admin sedang logout.`
    ].join('\n');

    const sent = await sendFonnteTextWorker(fonnteToken, ADMIN_WA, msg);
    return jsonResponse({ ok: true, sent, adminWa: ADMIN_WA }, 200);
  } catch (err) {
    return jsonResponse({ ok: false, error: err.message || 'Gagal kirim notif admin.' }, 500);
  }
}

async function handleEwalletNotify(body, baseUrl, docPrefix, headers) {
  try {
    const orderId = String(body.orderId || '').trim();
    if (!orderId) return jsonResponse({ ok: false, error: 'orderId wajib diisi.' }, 400);

    if (String(body.kind || '') === 'qris_bayar') {
      const [qbDoc, gwDoc] = await Promise.all([
        firestoreGetDoc(baseUrl, headers, `qrisBayarOrders/${orderId}`),
        firestoreGetDoc(baseUrl, headers, 'settings/waGateway')
      ]);
      if (!qbDoc || !qbDoc.fields) {
        return jsonResponse({ ok: false, error: 'Order Bayar QRIS tidak ditemukan.' }, 404);
      }
      const fonnteToken = readStrField(gwDoc?.fields?.fonnteToken).trim();
      if (!fonnteToken) {
        return jsonResponse({ ok: false, error: 'Token Fonnte belum diatur di Admin.' }, 500);
      }
      const f = qbDoc.fields;
      const userName = readStrField(f.userName) || 'Mitra';
      const userPhone = normalize62(readStrField(f.userPhone) || '');
      const nominal = readNumField(f.nominal);
      const biayaAdmin = readNumField(f.biayaAdmin);
      const totalCharge = readNumField(f.totalCharge) || (nominal + biayaAdmin);
      const adminMsg = [
        `📷 *BAYAR QRIS BARU (SHOPEEPAY MANUAL)*`,
        `Pemesan: *${userName}* (${userPhone || '-'})`,
        `────────────────`,
        `Nominal QRIS: *${formatRupiah(nominal)}*`,
        `Biaya Admin: *${formatRupiah(biayaAdmin)}*`,
        `Potong Saldo Utama: *${formatRupiah(totalCharge)}*`,
        `────────────────`,
        `⚡ Buka tombol melayang *Admin* → tab *Bayar QRIS* → Unduh QRIS → Buka ShopeePay → Selesai (Tempel Ref).`,
        `ID Order: ${orderId}`
      ].join('\n');
      const adminSent = await sendFonnteTextWorker(fonnteToken, ADMIN_WA, adminMsg);
      if (userPhone && userPhone !== ADMIN_WA) {
        const autoReplyText = `[TOKO MODERN AFFILIATE] Permintaan Bayar QRIS ${formatRupiah(nominal)} sedang diproses Admin. Mohon menunggu konfirmasi.`;
        await sendFonnteTextWorker(fonnteToken, userPhone, autoReplyText);
      }
      await firestoreCommit(baseUrl, headers, [{
        update: {
          name: `${docPrefix}/qrisBayarOrders/${orderId}`,
          fields: {
            adminNotifiedAt: { integerValue: String(Date.now()) },
            adminNotifiedWa: { stringValue: ADMIN_WA },
            adminNotifiedOk: { booleanValue: adminSent }
          }
        },
        updateMask: { fieldPaths: ['adminNotifiedAt', 'adminNotifiedWa', 'adminNotifiedOk'] }
      }]);
      return jsonResponse({ ok: true, kind: 'qris_bayar', adminNotified: adminSent });
    }

    const [orderDoc, gwDoc] = await Promise.all([
      firestoreGetDoc(baseUrl, headers, `ewalletOrders/${orderId}`),
      firestoreGetDoc(baseUrl, headers, 'settings/waGateway')
    ]);
    if (!orderDoc || !orderDoc.fields) {
      return jsonResponse({ ok: false, error: 'Order E-Wallet tidak ditemukan.' }, 404);
    }

    const fonnteToken = readStrField(gwDoc?.fields?.fonnteToken).trim();
    if (!fonnteToken) {
      return jsonResponse({ ok: false, error: 'Token Fonnte belum diatur di Admin.' }, 500);
    }

    const f = orderDoc.fields;
    const provider = readStrField(f.provider) || 'E-Wallet';
    const targetNumber = readStrField(f.targetNumber) || '-';
    const nominal = readNumField(f.nominal);
    const biayaAdmin = readNumField(f.biayaAdmin);
    const totalCharge = readNumField(f.totalCharge);
    const modalFee = readNumField(f.modalFee);
    const source = readStrField(f.source) || 'toko_modern';
    const userRole = readStrField(f.userRole) || 'member';
    const userName = readStrField(f.userName) || 'Pengguna';
    const userPhone = normalize62(readStrField(f.userPhone) || '');
    const brandName = readStrField(f.brandName) || (source === 'master_pulsa' ? 'MASTER PULSA' : 'TOKO MODERN AFILIATTE');

    const sourceLabel = source === 'master_pulsa'
      ? `MASTER PULSA (${userRole === 'agen' ? 'AGEN' : 'MASTER'} - ${brandName})`
      : 'TOKO MODERN AFILIATTE';

    const adminMsg = [
      `🔔 *TOP UP E-WALLET BARU (MANUAL)*`,
      `Sumber: *${sourceLabel}*`,
      `Pemesan: *${userName}* (${userPhone || '-'})`,
      `────────────────`,
      `E-Wallet: *${provider}*`,
      `No Tujuan: *${targetNumber}*`,
      `Nominal: *${formatRupiah(nominal)}*`,
      `Biaya Admin Pelanggan: *${formatRupiah(biayaAdmin)}*`,
      `Modal Fee: *${formatRupiah(modalFee)}*`,
      `Potong Saldo Pemesan: *${formatRupiah(totalCharge)}*`,
      `────────────────`,
      `⚡ Segera proses manual lalu klik *Selesai* atau *Gagal* di Dashboard Admin Toko Modern (Menu PPOB).`,
      `ID Order: ${orderId}`
    ].join('\n');

    const adminSent = await sendFonnteTextWorker(fonnteToken, ADMIN_WA, adminMsg);

    const autoReplyText = `[${brandName}] Mohon menunggu beberapa saat, transaksi top up ${provider} ${formatRupiah(nominal)} ke ${targetNumber} sedang di proses.`;
    if (userPhone && userPhone !== ADMIN_WA) {
      await sendFonnteTextWorker(fonnteToken, userPhone, autoReplyText);
    }

    await firestoreCommit(baseUrl, headers, [{
      update: {
        name: `${docPrefix}/ewalletOrders/${orderId}`,
        fields: {
          adminNotifiedAt: { integerValue: String(Date.now()) },
          adminNotifiedWa: { stringValue: ADMIN_WA },
          adminNotifiedOk: { booleanValue: adminSent }
        }
      },
      updateMask: { fieldPaths: ['adminNotifiedAt', 'adminNotifiedWa', 'adminNotifiedOk'] }
    }]);

    return jsonResponse({ ok: true, notified: adminSent, adminWa: ADMIN_WA }, 200);
  } catch (err) {
    return jsonResponse({ ok: false, error: String(err?.message || err) }, 500);
  }
}
