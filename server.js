const express = require('express');
const axios = require('axios');
const cors = require('cors');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const CryptoJS = require('crypto-js');
const { MongoClient } = require('mongodb');

const app = express();
const PORT = process.env.PORT || 3000;

// 信任反向代理（Render 環境取得真實用戶端 IP 必須開啟）
app.set('trust proxy', 1);

// ==========================================
// 環境變數設定（部署至 Render 時請在 Environment Variables 設定）
// ==========================================
const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const ADMIN_PASS = process.env.ADMIN_PASS || 'admin123456';
const JWT_SECRET = process.env.JWT_SECRET || crypto.createHash('sha256').update(`${ADMIN_USER}:${ADMIN_PASS}:tvbox_secret`).digest('hex');
const MONGODB_URI = process.env.MONGODB_URI || '';
const SOURCES_FILE_PATH = process.env.SOURCES_FILE_PATH || '/etc/secrets/20260218.txt';
const LOCAL_DB_PATH = path.join(__dirname, 'data', 'db.json');

app.use(cors());
app.use(express.json({ limit: '15mb' }));
app.use(express.static(path.join(__dirname, 'public')));

// ==========================================
// 防休眠專屬輕量介面（不查資料庫、幾乎零流量）
// ==========================================
app.get('/ping', (req, res) => {
    res.status(200).send('OK');
});

// 後台管理頁面路由
app.get('/admin', (req, res) => {
    res.sendFile(path.join(__dirname, 'public', 'admin.html'));
});

// ==========================================
// 資料庫層：優先使用 MongoDB Atlas（Render 永久保存），未設定時自動降級本機 JSON
// ==========================================
let mongoDb = null;
let localData = { keys: [], settings: {} };

function loadLocalDb() {
    try {
        if (fs.existsSync(LOCAL_DB_PATH)) {
            localData = JSON.parse(fs.readFileSync(LOCAL_DB_PATH, 'utf-8'));
            if (!Array.isArray(localData.keys)) localData.keys = [];
            if (!localData.settings) localData.settings = {};
        }
    } catch (e) {
        console.error('讀取本機資料庫失敗:', e.message);
    }
}

function saveLocalDb() {
    try {
        const dir = path.dirname(LOCAL_DB_PATH);
        if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
        fs.writeFileSync(LOCAL_DB_PATH, JSON.stringify(localData, null, 2), 'utf-8');
    } catch (e) {
        console.error('寫入本機資料庫失敗:', e.message);
    }
}

async function initDatabase() {
    if (MONGODB_URI) {
        try {
            const client = new MongoClient(MONGODB_URI);
            await client.connect();
            mongoDb = client.db();
            await mongoDb.collection('keys').createIndex({ key: 1 }, { unique: true });
            console.log('✅ 已成功連線至 MongoDB 雲端資料庫');
        } catch (err) {
            console.error('❌ MongoDB 連線失敗，暫時降級為本機儲存:', err.message);
            loadLocalDb();
        }
    } else {
        console.warn('⚠️ 未設定 MONGODB_URI，目前使用本機檔案儲存（Render 免費版重啟後資料會重置，上線請務必設定 MONGODB_URI）');
        loadLocalDb();
    }
}

// 資料庫通用 CRUD 封裝
const dbStore = {
    async findKey(keyStr) {
        if (mongoDb) return await mongoDb.collection('keys').findOne({ key: keyStr });
        return localData.keys.find(k => k.key === keyStr) || null;
    },
    async getAllKeys() {
        if (mongoDb) return await mongoDb.collection('keys').find({}).sort({ createdAt: -1 }).toArray();
        return [...localData.keys].sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0));
    },
    async insertKeys(docs) {
        if (mongoDb) {
            await mongoDb.collection('keys').insertMany(docs);
        } else {
            localData.keys.push(...docs);
            saveLocalDb();
        }
    },
    async updateKey(keyStr, updateFields) {
        if (mongoDb) {
            await mongoDb.collection('keys').updateOne({ key: keyStr }, { $set: updateFields });
        } else {
            const idx = localData.keys.findIndex(k => k.key === keyStr);
            if (idx !== -1) {
                localData.keys[idx] = { ...localData.keys[idx], ...updateFields };
                saveLocalDb();
            }
        }
    },
    async deleteKey(keyStr) {
        if (mongoDb) {
            await mongoDb.collection('keys').deleteOne({ key: keyStr });
        } else {
            localData.keys = localData.keys.filter(k => k.key !== keyStr);
            saveLocalDb();
        }
    },
    async getSetting(id) {
        if (mongoDb) {
            const doc = await mongoDb.collection('settings').findOne({ _id: id });
            return doc ? doc.value : null;
        }
        return localData.settings[id] || null;
    },
    async setSetting(id, value) {
        if (mongoDb) {
            await mongoDb.collection('settings').updateOne(
                { _id: id },
                { $set: { value, updatedAt: Date.now() } },
                { upsert: true }
            );
        } else {
            localData.settings[id] = value;
            saveLocalDb();
        }
    }
};

// ==========================================
// 常見 AES 金鑰庫與設定檔解析
// ==========================================
const KNOWN_KEYS = [
    { key: '1234567890123456', iv: '1234567890123456' },
    { key: '2023061618181818', iv: '2023061618181818' },
    { key: '0123456789abcdef', iv: '0123456789abcdef' },
    { key: 'feimao2023080808', iv: 'feimao2023080808' },
    { key: 'fantaiying666666', iv: 'fantaiying666666' }
];

function tryDecryptConfig(rawStr) {
    if (typeof rawStr !== 'string') return rawStr;
    let cleanStr = rawStr.trim();
    if (cleanStr.startsWith('{') && cleanStr.endsWith('}')) {
        try { return JSON.parse(cleanStr); } catch (e) {}
    }
    try {
        const decoded = Buffer.from(cleanStr, 'base64').toString('utf-8');
        if (decoded.trim().startsWith('{')) return JSON.parse(decoded.trim());
    } catch (e) {}
    for (const item of KNOWN_KEYS) {
        try {
            const key = CryptoJS.enc.Utf8.parse(item.key);
            const iv = CryptoJS.enc.Utf8.parse(item.iv);
            const decrypted = CryptoJS.AES.decrypt(cleanStr, key, {
                iv: iv, mode: CryptoJS.mode.CBC, padding: CryptoJS.pad.Pkcs7
            }).toString(CryptoJS.enc.Utf8);
            if (decrypted && decrypted.trim().startsWith('{')) return JSON.parse(decrypted.trim());
        } catch (e) {}
    }
    return null;
}

// ==========================================
// 隱藏訊號源管理（前端永遠只拿到不透明 ID，絕不外洩真實網址）
// ==========================================
let hiddenDirectSites = new Map();
let hiddenRemoteLines = new Map();
let dynamicRemoteSites = new Map();
let currentRawSourcesText = '';

function hashId(prefix, str) {
    return prefix + crypto.createHash('md5').update(str).digest('hex').slice(0, 10);
}

function applyHiddenSourcesFromRaw(rawText) {
    hiddenDirectSites.clear();
    hiddenRemoteLines.clear();
    currentRawSourcesText = rawText || '';

    if (!rawText) return { directCount: 0, lineCount: 0 };
    const configObj = tryDecryptConfig(rawText);
    if (!configObj || typeof configObj !== 'object') {
        return { directCount: 0, lineCount: 0, error: '無法解析設定檔格式' };
    }

    if (Array.isArray(configObj.sites)) {
        configObj.sites.forEach((s, idx) => {
            if (!s || !s.api || typeof s.api !== 'string' || !s.api.startsWith('http')) return;
            const id = s.key ? `d_${s.key}` : `d_${idx}`;
            hiddenDirectSites.set(id, {
                id,
                name: s.name || `直鏈站點 ${idx + 1}`,
                type: s.type || 1,
                api: s.api.trim()
            });
        });
    }

    if (Array.isArray(configObj.urls)) {
        configObj.urls.forEach((u, idx) => {
            if (!u || !u.url || typeof u.url !== 'string') return;
            const id = `line_${idx}`;
            hiddenRemoteLines.set(id, {
                id,
                name: u.name || `遠端線路 ${idx + 1}`,
                url: u.url.trim()
            });
        });
    }

    return {
        directCount: hiddenDirectSites.size,
        lineCount: hiddenRemoteLines.size
    };
}

async function loadInitialHiddenSources() {
    const dbSources = await dbStore.getSetting('sources_config');
    if (dbSources) {
        const res = applyHiddenSourcesFromRaw(dbSources);
        console.log(`✅ 已從資料庫載入隱藏訊號源（直鏈: ${res.directCount} 站, 遠端線路: ${res.lineCount} 條）`);
        return;
    }

    if (SOURCES_FILE_PATH && fs.existsSync(SOURCES_FILE_PATH)) {
        try {
            const raw = fs.readFileSync(SOURCES_FILE_PATH, 'utf-8');
            const res = applyHiddenSourcesFromRaw(raw);
            console.log(`✅ 已從 Secret File (${SOURCES_FILE_PATH}) 載入隱藏訊號源（直鏈: ${res.directCount} 站, 遠端線路: ${res.lineCount} 條）`);
            return;
        } catch (e) {
            console.error('讀取 Secret File 失敗:', e.message);
        }
    }

    if (process.env.SOURCES_JSON) {
        const res = applyHiddenSourcesFromRaw(process.env.SOURCES_JSON);
        console.log(`✅ 已從環境變數 SOURCES_JSON 載入隱藏訊號源（直鏈: ${res.directCount} 站, 遠端線路: ${res.lineCount} 條）`);
        return;
    }

    console.warn('⚠️ 尚未設定隱藏訊號源，請至 /admin 後台貼上或上傳您的訊號源設定檔。');
}

function resolveSiteById(siteId) {
    if (!siteId) return null;
    return hiddenDirectSites.get(siteId) || dynamicRemoteSites.get(siteId) || null;
}

// ==========================================
// 管理者 Token 簽發與驗證
// ==========================================
function signAdminToken() {
    const payload = Buffer.from(JSON.stringify({
        role: 'admin',
        user: ADMIN_USER,
        exp: Date.now() + 24 * 60 * 60 * 1000
    })).toString('base64url');
    const sig = crypto.createHmac('sha256', JWT_SECRET).update(payload).digest('base64url');
    return `${payload}.${sig}`;
}

function verifyAdminToken(token) {
    if (!token || !token.includes('.')) return false;
    const [payload, sig] = token.split('.');
    const expected = crypto.createHmac('sha256', JWT_SECRET).update(payload).digest('base64url');
    if (sig !== expected) return false;
    try {
        const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf-8'));
        return data.role === 'admin' && data.exp > Date.now();
    } catch (e) {
        return false;
    }
}

function requireAdmin(req, res, next) {
    const auth = req.headers.authorization || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
    if (!verifyAdminToken(token)) {
        return res.status(401).json({ error: '管理者登入已逾期或無權限，請重新登入' });
    }
    next();
}

// ==========================================
// 防暴力破解：IP 階梯式冷卻 + 錯 10 次封鎖 30 分鐘
// ==========================================
const ipAuthTracker = new Map(); // ip -> { failCount, cooldownUntil, blockedUntil }

function getClientIp(req) {
    const forwarded = req.headers['x-forwarded-for'];
    if (forwarded && typeof forwarded === 'string') {
        return forwarded.split(',')[0].trim();
    }
    return req.ip || req.socket?.remoteAddress || 'unknown';
}

function getIpSecurityStatus(ip) {
    const now = Date.now();
    const rec = ipAuthTracker.get(ip);
    if (!rec) return { blocked: false, waitSec: 0, failCount: 0 };

    // 1. 檢查是否處於「錯滿10次封鎖30分鐘」期間
    if (rec.blockedUntil && now < rec.blockedUntil) {
        return {
            blocked: true,
            isIpBanned: true,
            waitSec: Math.ceil((rec.blockedUntil - now) / 1000),
            failCount: rec.failCount
        };
    }

    // 30 分鐘封鎖期已過，自動解除並重置計數
    if (rec.blockedUntil && now >= rec.blockedUntil) {
        ipAuthTracker.delete(ip);
        return { blocked: false, waitSec: 0, failCount: 0 };
    }

    // 2. 檢查是否處於階梯式冷卻期
    if (rec.cooldownUntil && now < rec.cooldownUntil) {
        return {
            blocked: true,
            isIpBanned: false,
            waitSec: Math.ceil((rec.cooldownUntil - now) / 1000),
            failCount: rec.failCount
        };
    }

    return { blocked: false, waitSec: 0, failCount: rec.failCount };
}

function recordAuthFailure(ip) {
    const now = Date.now();
    const rec = ipAuthTracker.get(ip) || { failCount: 0, cooldownUntil: 0, blockedUntil: 0 };
    rec.failCount += 1;

    let waitSec = 0;
    let isIpBanned = false;

    if (rec.failCount >= 10) {
        // 錯誤達 10 次以上：直接封鎖該 IP 30 分鐘 (1800 秒)
        waitSec = 30 * 60;
        rec.blockedUntil = now + waitSec * 1000;
        rec.cooldownUntil = rec.blockedUntil;
        isIpBanned = true;
    } else if (rec.failCount >= 3) {
        // 錯誤第 3 次等 30 秒，第 4 次 60 秒，第 5 次 120 秒... 錯越多次等越久
        waitSec = 30 * Math.pow(2, rec.failCount - 3);
        rec.cooldownUntil = now + waitSec * 1000;
    }

    ipAuthTracker.set(ip, rec);
    return { failCount: rec.failCount, waitSec, isIpBanned };
}

function clearAuthFailure(ip) {
    ipAuthTracker.delete(ip);
}

// ==========================================
// 使用者金鑰驗證 + 單機即時即時比對（不快取綁定狀態，確保 Reset 後換集數秒踢）
// ==========================================
const lastUsedThrottle = new Map(); // keyStr -> timestamp

function parseDeviceLabel(ua = '') {
    let os = '未知系統';
    if (/iPhone/i.test(ua)) os = 'iPhone';
    else if (/iPad/i.test(ua)) os = 'iPad';
    else if (/Android/i.test(ua)) os = 'Android';
    else if (/Windows/i.test(ua)) os = 'Windows';
    else if (/Macintosh|Mac OS/i.test(ua)) os = 'Mac';

    let browser = '瀏覽器';
    if (/CriOS|Chrome/i.test(ua) && !/Edg/i.test(ua)) browser = 'Chrome';
    else if (/Safari/i.test(ua) && !/Chrome/i.test(ua)) browser = 'Safari';
    else if (/Edg/i.test(ua)) browser = 'Edge';
    else if (/Firefox/i.test(ua)) browser = 'Firefox';
    else if (/Line/i.test(ua)) browser = 'LINE內建';

    return `${os} / ${browser}`;
}

async function validateUserKey(keyStr, deviceId, userAgent = '', allowBind = false) {
    const cleanKey = (keyStr || '').trim().toUpperCase();
    const cleanDid = (deviceId || '').trim();
    if (!cleanKey) return { ok: false, code: 401, error: '請輸入授權金鑰', isWrongKey: false };
    if (!cleanDid) return { ok: false, code: 401, error: '無法識別裝置，請勿使用受限環境開啟', isWrongKey: false };

    // 每次都即時向資料庫比對目前金鑰綁定的 deviceId，確保 Reset 或轉移裝置後舊裝置切換影片立刻失效
    let doc = await dbStore.findKey(cleanKey);

    if (!doc) {
        return { ok: false, code: 403, error: '無效的授權金鑰，請確認輸入是否正確', isWrongKey: true };
    }
    if (!doc.isActive) {
        return { ok: false, code: 403, error: '此金鑰已被管理員停用', isWrongKey: false };
    }
    if (doc.expiresAt && Date.now() > doc.expiresAt) {
        return { ok: false, code: 403, error: '此金鑰已過期，請聯繫管理員續約', isWrongKey: false };
    }

    // 單一裝置綁定檢查
    if (!doc.deviceId) {
        if (!allowBind) {
            return { ok: false, code: 401, error: '此金鑰已被重置解綁，請重新驗證啟用', isWrongKey: false };
        }
        const now = Date.now();
        const updates = {
            deviceId: cleanDid,
            deviceInfo: parseDeviceLabel(userAgent),
            lastUsedAt: now
        };
        if (!doc.activatedAt) {
            updates.activatedAt = now;
            if (doc.type === 'timed' && doc.durationDays > 0) {
                updates.expiresAt = now + doc.durationDays * 24 * 60 * 60 * 1000;
            }
        }
        await dbStore.updateKey(cleanKey, updates);
        doc = { ...doc, ...updates };
    } else if (doc.deviceId !== cleanDid) {
        return { ok: false, code: 403, error: '此金鑰已綁定其他裝置，目前裝置已失效（如需換機請聯繫管理員 Reset 解綁）', isWrongKey: false };
    } else {
        const lastPing = lastUsedThrottle.get(cleanKey) || 0;
        if (Date.now() - lastPing > 5 * 60 * 1000) {
            lastUsedThrottle.set(cleanKey, Date.now());
            dbStore.updateKey(cleanKey, { lastUsedAt: Date.now() }).catch(() => {});
        }
    }

    return { ok: true, doc };
}

async function requireUserAuth(req, res, next) {
    const keyStr = req.headers['x-access-key'] || req.query.key || '';
    const deviceId = req.headers['x-device-id'] || req.query.did || '';
    const result = await validateUserKey(keyStr, deviceId, req.headers['user-agent'] || '', false);
    if (!result.ok) {
        return res.status(result.code).json({ error: result.error, authFailed: true });
    }
    req.userKeyDoc = result.doc;
    next();
}

// ==========================================
// 使用者驗證 API（含防暴力破解冷卻與 IP 封鎖）
// ==========================================
app.post('/api/auth/verify', async (req, res) => {
    const clientIp = getClientIp(req);
    const ipStatus = getIpSecurityStatus(clientIp);

    if (ipStatus.blocked) {
        if (ipStatus.isIpBanned) {
            const mins = Math.ceil(ipStatus.waitSec / 60);
            return res.status(429).json({
                ok: false,
                error: `錯誤次數過多，您的 IP 已被暫時封鎖 30 分鐘（剩餘約 ${mins} 分鐘）`,
                waitSec: ipStatus.waitSec,
                isIpBanned: true
            });
        }
        return res.status(429).json({
            ok: false,
            error: `嘗試過於頻繁，請等待 ${ipStatus.waitSec} 秒後再試`,
            waitSec: ipStatus.waitSec,
            isIpBanned: false
        });
    }

    const { key, deviceId } = req.body || {};
    const result = await validateUserKey(key, deviceId, req.headers['user-agent'] || '', true);

    if (!result.ok) {
        // 若為輸入錯誤金鑰，累計該 IP 錯誤次數並計算冷卻/封鎖時間
        if (result.isWrongKey) {
            const penalty = recordAuthFailure(clientIp);
            if (penalty.isIpBanned) {
                return res.status(429).json({
                    ok: false,
                    error: `金鑰連續錯誤達 ${penalty.failCount} 次，此 IP 已被封鎖 30 分鐘`,
                    waitSec: penalty.waitSec,
                    isIpBanned: true
                });
            }
            if (penalty.waitSec > 0) {
                return res.status(429).json({
                    ok: false,
                    error: `金鑰輸入錯誤（累計 ${penalty.failCount} 次），請等待 ${penalty.waitSec} 秒後再試`,
                    waitSec: penalty.waitSec,
                    isIpBanned: false
                });
            }
            const remainBeforeCooldown = Math.max(0, 3 - penalty.failCount);
            const hint = remainBeforeCooldown > 0 ? `（再錯 ${remainBeforeCooldown} 次將進入冷卻等待）` : '';
            return res.status(result.code).json({
                ok: false,
                error: `${result.error}${hint}`,
                waitSec: 0
            });
        }

        return res.status(result.code).json({ ok: false, error: result.error, waitSec: 0 });
    }

    // 驗證成功，清除該 IP 的錯誤紀錄
    clearAuthFailure(clientIp);

    const d = result.doc;
    res.json({
        ok: true,
        key: d.key,
        type: d.type,
        expiresAt: d.expiresAt || null,
        note: d.note || ''
    });
});


// ==========================================
// 使用者雲端同步 API（觀看紀錄與我的最愛綁定金鑰）
// ==========================================
app.get('/api/user/data', requireUserAuth, async (req, res) => {
    try {
        const doc = req.userKeyDoc;
        res.json({
            ok: true,
            favorites: Array.isArray(doc.favorites) ? doc.favorites : [],
            history: Array.isArray(doc.history) ? doc.history : []
        });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

app.post('/api/user/data', requireUserAuth, async (req, res) => {
    try {
        const cleanKey = req.userKeyDoc.key;
        const { favorites, history } = req.body || {};
        const updates = {};
        if (Array.isArray(favorites)) updates.favorites = favorites.slice(0, 200);
        if (Array.isArray(history)) updates.history = history.slice(0, 30);
        if (Object.keys(updates).length > 0) {
            await dbStore.updateKey(cleanKey, updates);
        }
        res.json({ ok: true });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

// 切換集數／點擊新影片時的即時輕量裝置綁定校驗（僅比對 deviceId，極省資源）
app.get('/api/auth/check-session', requireUserAuth, (req, res) => {
    res.json({ ok: true });
});

// ==========================================
// 最高管理者後台 API (/api/admin/*)
// ==========================================
app.post('/api/admin/login', (req, res) => {
    const { username, password } = req.body || {};
    if (username === ADMIN_USER && password === ADMIN_PASS) {
        return res.json({ ok: true, token: signAdminToken() });
    }
    res.status(401).json({ ok: false, error: '帳號或密碼錯誤' });
});

app.get('/api/admin/keys', requireAdmin, async (req, res) => {
    try {
        const keys = await dbStore.getAllKeys();
        res.json({ ok: true, keys, usingMongo: !!mongoDb });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

function generateRandomKey(prefix = 'TVB') {
    const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    const part = (len) => Array.from({ length: len }, () => chars[crypto.randomInt(chars.length)]).join('');
    const p = (prefix || 'TVB').toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 6) || 'TVB';
    return `${p}-${part(4)}-${part(4)}-${part(4)}`;
}

app.post('/api/admin/keys/generate', requireAdmin, async (req, res) => {
    try {
        const count = Math.max(1, Math.min(200, parseInt(req.body.count, 10) || 1));
        const type = req.body.type === 'permanent' ? 'permanent' : 'timed';
        const durationDays = type === 'permanent' ? 0 : Math.max(1, parseInt(req.body.durationDays, 10) || 365);
        const note = (req.body.note || '').trim();
        const prefix = req.body.prefix || (type === 'permanent' ? 'VIP' : 'YR1');

        const now = Date.now();
        const newDocs = [];
        for (let i = 0; i < count; i++) {
            newDocs.push({
                key: generateRandomKey(prefix),
                type,
                durationDays,
                isActive: true,
                deviceId: null,
                deviceInfo: '',
                resetCount: 0,
                note,
                createdAt: now + i,
                activatedAt: null,
                expiresAt: null,
                lastUsedAt: null,
                favorites: [],
                history: []
            });
        }
        await dbStore.insertKeys(newDocs);
        res.json({ ok: true, generated: newDocs });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

app.post('/api/admin/keys/toggle', requireAdmin, async (req, res) => {
    const { key, isActive } = req.body || {};
    if (!key) return res.status(400).json({ error: '缺少金鑰' });
    await dbStore.updateKey(key, { isActive: !!isActive });
    res.json({ ok: true });
});

app.post('/api/admin/keys/reset-device', requireAdmin, async (req, res) => {
    const { key } = req.body || {};
    if (!key) return res.status(400).json({ error: '缺少金鑰' });
    const doc = await dbStore.findKey(key);
    if (!doc) return res.status(404).json({ error: '找不到此金鑰' });

    await dbStore.updateKey(key, {
        deviceId: null,
        deviceInfo: '',
        resetCount: (doc.resetCount || 0) + 1
    });
    res.json({ ok: true });
});

app.post('/api/admin/keys/update', requireAdmin, async (req, res) => {
    const { key, note, extendDays } = req.body || {};
    if (!key) return res.status(400).json({ error: '缺少金鑰' });
    const doc = await dbStore.findKey(key);
    if (!doc) return res.status(404).json({ error: '找不到此金鑰' });

    const updates = {};
    if (typeof note === 'string') updates.note = note.trim();
    const addDays = parseInt(extendDays, 10) || 0;
    if (addDays !== 0 && doc.type === 'timed') {
        if (doc.expiresAt) {
            const base = Math.max(doc.expiresAt, Date.now());
            updates.expiresAt = base + addDays * 24 * 60 * 60 * 1000;
        } else {
            updates.durationDays = Math.max(1, (doc.durationDays || 365) + addDays);
        }
    }
    await dbStore.updateKey(key, updates);
    res.json({ ok: true });
});

app.delete('/api/admin/keys/:key', requireAdmin, async (req, res) => {
    const key = req.params.key;
    await dbStore.deleteKey(key);
    res.json({ ok: true });
});

app.get('/api/admin/sources', requireAdmin, (req, res) => {
    res.json({
        ok: true,
        rawContent: currentRawSourcesText,
        directSites: Array.from(hiddenDirectSites.values()).map(s => ({ id: s.id, name: s.name, type: s.type })),
        lines: Array.from(hiddenRemoteLines.values()).map(l => ({ id: l.id, name: l.name }))
    });
});

app.post('/api/admin/sources', requireAdmin, async (req, res) => {
    const { rawContent } = req.body || {};
    if (!rawContent || !rawContent.trim()) {
        return res.status(400).json({ error: '設定檔內容不可為空' });
    }
    const testParsed = tryDecryptConfig(rawContent);
    if (!testParsed || typeof testParsed !== 'object') {
        return res.status(400).json({ error: '無法解析該設定檔，請確認為有效的 JSON 或支援的加密格式' });
    }
    const stats = applyHiddenSourcesFromRaw(rawContent);
    await dbStore.setSetting('sources_config', rawContent);
    res.json({
        ok: true,
        ...stats,
        directSites: Array.from(hiddenDirectSites.values()).map(s => ({ id: s.id, name: s.name, type: s.type })),
        lines: Array.from(hiddenRemoteLines.values()).map(l => ({ id: l.id, name: l.name }))
    });
});

// ==========================================
// 影視核心 API
// ==========================================
app.get('/api/sources', requireUserAuth, (req, res) => {
    res.json({
        directSites: Array.from(hiddenDirectSites.values()).map(s => ({
            id: s.id,
            name: s.name,
            type: s.type
        })),
        lines: Array.from(hiddenRemoteLines.values()).map(l => ({
            id: l.id,
            name: l.name
        }))
    });
});

app.get('/api/fetch-config', requireUserAuth, async (req, res) => {
    const { lineId } = req.query;
    const lineObj = hiddenRemoteLines.get(lineId);
    if (!lineObj) return res.status(404).json({ sites: [], errorMsg: '找不到對應的線路代號' });

    try {
        const targetUrl = encodeURI(lineObj.url);
        const response = await axios.get(targetUrl, {
            headers: { 'User-Agent': 'okhttp/3.15.0', 'Accept': '*/*' },
            timeout: 8000,
            responseType: 'text'
        });
        let configObj = tryDecryptConfig(response.data);
        if (!configObj || typeof configObj !== 'object' || !Array.isArray(configObj.sites)) {
            return res.json({ sites: [], errorMsg: '該遠端線路未回傳標準站點或解析受限' });
        }

        const safeSites = [];
        const seenApis = new Set();
        configObj.sites.forEach((s) => {
            if (!s || !s.api || typeof s.api !== 'string') return;
            if (s.type === 3 && !s.api.startsWith('http')) return;
            if (!s.api.startsWith('http')) return;

            const normApi = s.api.trim().replace(/\/$/, '');
            if (seenApis.has(normApi)) return;
            seenApis.add(normApi);

            let existingDirect = Array.from(hiddenDirectSites.values()).find(d => d.api.replace(/\/$/, '') === normApi);
            let siteId = existingDirect ? existingDirect.id : hashId('r_', normApi);
            if (!existingDirect) {
                dynamicRemoteSites.set(siteId, {
                    id: siteId,
                    name: s.name || '遠端站點',
                    type: s.type || 1,
                    api: s.api.trim()
                });
            }
            safeSites.push({
                id: siteId,
                name: s.name || '遠端站點',
                type: s.type || 1
            });
        });

        res.json({ sites: safeSites, fromRemote: true });
    } catch (err) {
        res.json({ sites: [], errorMsg: `遠端連線失敗: ${err.message}` });
    }
});

app.get('/api/cms/list', requireUserAuth, async (req, res) => {
    const { siteId, pg, t, wd, ac } = req.query;
    const site = resolveSiteById(siteId);
    if (!site) return res.status(400).json({ error: '無效的站點代號，請重新整理線路' });

    try {
        const api = site.api;
        const separator = api.includes('?') ? '&' : '?';
        let queryParams = ac ? `ac=${ac}` : 'ac=detail';
        if (wd) queryParams += `&wd=${encodeURIComponent(wd)}`;
        if (t) queryParams += `&t=${encodeURIComponent(t)}`;
        queryParams += `&pg=${pg ? pg : '1'}`;
        const url = `${api}${separator}${queryParams}`;

        const response = await axios.get(url, {
            headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)' },
            timeout: 12000
        });
        res.json(response.data);
    } catch (err) {
        res.status(500).json({ error: `獲取片源失敗: ${err.message}` });
    }
});

app.get('/api/proxy-m3u8', requireUserAuth, async (req, res) => {
    const targetUrl = req.query.url;
    const keyStr = req.headers['x-access-key'] || req.query.key || '';
    const deviceId = req.headers['x-device-id'] || req.query.did || '';
    if (!targetUrl) return res.status(400).send('缺少 url 參數');

    try {
        const response = await axios.get(targetUrl, {
            headers: {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)',
                'Referer': targetUrl
            },
            responseType: 'text',
            timeout: 15000
        });

        res.setHeader('Access-Control-Allow-Origin', '*');
        res.setHeader('Content-Type', 'application/vnd.apple.mpegurl');

        const lines = response.data.split('\n');
        const rewritten = lines.map(line => {
            const trimmed = line.trim();
            if (!trimmed || trimmed.startsWith('#')) return line;

            const absoluteUrl = new URL(trimmed, targetUrl).href;

            if (trimmed.endsWith('.m3u8') || trimmed.includes('.m3u8?')) {
                return `/api/proxy-m3u8?url=${encodeURIComponent(absoluteUrl)}&key=${encodeURIComponent(keyStr)}&did=${encodeURIComponent(deviceId)}`;
            }
            return absoluteUrl;
        }).join('\n');

        res.send(rewritten);
    } catch (err) {
        res.status(502).send(`代理 m3u8 失敗: ${err.message}`);
    }
});

(async () => {
    await initDatabase();
    await loadInitialHiddenSources();
    app.listen(PORT, () => {
        console.log(`🚀 伺服器已啟動：http://localhost:${PORT}`);
        console.log(`🔐 最高權限後台：http://localhost:${PORT}/admin`);
        console.log(`💓 防休眠監控點：http://localhost:${PORT}/ping`);
    });
})();