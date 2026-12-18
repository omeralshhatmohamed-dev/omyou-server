/**
 * OMYOU backend. Zero dependencies: runs on plain Node 18+.
 *
 * What it does:
 *  - accounts with hashed passwords (scrypt), no plaintext anywhere
 *  - the approval queue the developer app reads
 *  - balances, point log, task values, invites
 *  - one assistant endpoint that holds the model key server-side only
 *
 * Storage: one JSON file (DATA_FILE). Set DEV_CODE before first run.
 * Start:  node server.js
 */
'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const PORT = Number(process.env.PORT || 8080);
const DATA_FILE = process.env.DATA_FILE || path.join(__dirname, 'data.json');
const DEV_CODE = process.env.DEV_CODE || '';
const MODEL_URL = process.env.MODEL_URL || 'https://api.openai.com/v1/chat/completions';
const MODEL_KEY = process.env.MODEL_KEY || '';
const MODEL_NAME = process.env.MODEL_NAME || 'gpt-4o-mini';
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || '*';

/* ---------------- storage ---------------- */

const DEFAULT_TASKS = [
    { id: 'ads', title: 'مشاهدة إعلانات', diamonds: 2, gold: 50, dailyLimit: 10 },
    { id: 'channels', title: 'اشتراك في قنوات', diamonds: 5, gold: 100, dailyLimit: 0 },
    { id: 'likes', title: 'لايكات', diamonds: 1, gold: 20, dailyLimit: 0 },
    { id: 'books', title: 'قراءة كتب', diamonds: 8, gold: 150, dailyLimit: 0 },
    { id: 'surveys', title: 'استبيانات', diamonds: 10, gold: 200, dailyLimit: 0 },
];

function freshDb() {
    return {
        users: [],
        sessions: {},
        devSessions: {},
        settings: { appName: 'OMYOU', inviteDiamonds: 25, inviteGold: 500, tasks: DEFAULT_TASKS },
    };
}

let db = freshDb();

function load() {
    try {
        db = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
        if (!db.settings || !db.settings.tasks) db = freshDb();
    } catch (error) {
        db = freshDb();
    }
}

function save() {
    const tmp = `${DATA_FILE}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
    fs.renameSync(tmp, DATA_FILE);
}

/* ---------------- helpers ---------------- */

function hash(password, salt) {
    return crypto.scryptSync(String(password), salt, 64).toString('hex');
}

function newSalt() {
    return crypto.randomBytes(16).toString('hex');
}

function token() {
    return crypto.randomBytes(24).toString('hex');
}

function dayKey(date) {
    const d = date || new Date();
    return `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, '0')}-${String(d.getUTCDate()).padStart(2, '0')}`;
}

function publicUser(user) {
    return {
        id: user.id,
        name: user.name,
        birth: user.birth,
        status: user.status,
        diamonds: user.diamonds,
        gold: user.gold,
        totalDiamonds: user.totalDiamonds,
        totalGold: user.totalGold,
        code: user.code,
        invitedBy: user.invitedBy,
        createdAt: user.createdAt,
        lastLogin: user.lastLogin,
        log: user.log.slice(0, 100),
    };
}

function makeCode(name) {
    const base = (String(name).replace(/[^a-zA-Z]/g, '').slice(0, 2) || 'OM').toUpperCase();
    for (let i = 0; i < 50; i += 1) {
        const code = `${base}${Math.floor(1000 + Math.random() * 9000)}`;
        if (!db.users.some((u) => u.code === code)) return code;
    }
    return `OM${Date.now().toString().slice(-4)}`;
}

function userFrom(req) {
    const header = req.headers.authorization || '';
    const raw = header.replace(/^Bearer\s+/i, '');
    const id = db.sessions[raw];
    if (!id) return null;
    return db.users.find((u) => u.id === id) || null;
}

function isDev(req) {
    const header = req.headers.authorization || '';
    const raw = header.replace(/^Bearer\s+/i, '');
    const stamp = db.devSessions[raw];
    return Boolean(stamp) && Date.now() - stamp < 1000 * 60 * 60 * 12;
}

function send(res, status, body) {
    const text = JSON.stringify(body);
    res.writeHead(status, {
        'content-type': 'application/json; charset=utf-8',
        'access-control-allow-origin': ALLOWED_ORIGIN,
        'access-control-allow-headers': 'content-type, authorization',
        'access-control-allow-methods': 'GET, POST, PATCH, DELETE, OPTIONS',
        'cache-control': 'no-store',
    });
    res.end(text);
}

function readBody(req) {
    return new Promise((resolve) => {
        let raw = '';
        req.on('data', (chunk) => {
            raw += chunk;
            if (raw.length > 1e6) req.destroy();
        });
        req.on('end', () => {
            try {
                resolve(raw ? JSON.parse(raw) : {});
            } catch (error) {
                resolve({});
            }
        });
    });
}

/* ---------------- rules ---------------- */

function grant(user, diamonds, gold, label) {
    user.diamonds = Math.max(0, user.diamonds + diamonds);
    user.gold = Math.max(0, user.gold + gold);
    if (diamonds > 0) user.totalDiamonds += diamonds;
    if (gold > 0) user.totalGold += gold;
    user.log.unshift({
        id: crypto.randomBytes(6).toString('hex'),
        at: Date.now(),
        label,
        diamonds,
        gold,
    });
    user.log = user.log.slice(0, 200);
}

/* ---------------- routes ---------------- */

async function handle(req, res) {
    if (req.method === 'OPTIONS') return send(res, 204, {});
    const url = new URL(req.url, 'http://localhost');
    const route = `${req.method} ${url.pathname}`;
    const body = req.method === 'GET' ? {} : await readBody(req);

    if (route === 'GET /health') return send(res, 200, { ok: true, users: db.users.length });

    /* ----- users ----- */

    if (route === 'POST /api/signup') {
        const name = String(body.name || '').trim();
        const password = String(body.password || '');
        const birth = String(body.birth || '');
        if (name.length < 2) return send(res, 400, { error: 'الاسم قصير' });
        if (password.length < 8) return send(res, 400, { error: 'كلمة السر لازم 8 حروف أو أرقام' });
        if (!birth) return send(res, 400, { error: 'تاريخ الميلاد مطلوب' });
        if (db.users.some((u) => u.name.toLowerCase() === name.toLowerCase())) {
            return send(res, 409, { error: 'الاسم مستخدم' });
        }
        const salt = newSalt();
        const user = {
            id: crypto.randomBytes(8).toString('hex'),
            name,
            salt,
            hash: hash(password, salt),
            birth,
            status: 'pending',
            diamonds: 0,
            gold: 0,
            totalDiamonds: 0,
            totalGold: 0,
            code: makeCode(name),
            invitedBy: String(body.inviteCode || '').trim() || null,
            invitePaid: false,
            createdAt: Date.now(),
            lastLogin: Date.now(),
            counts: {},
            claimed: [],
            log: [],
        };
        db.users.push(user);
        const t = token();
        db.sessions[t] = user.id;
        save();
        return send(res, 201, { token: t, user: publicUser(user), tasks: db.settings.tasks });
    }

    if (route === 'POST /api/login') {
        const name = String(body.name || '').trim();
        const user = db.users.find((u) => u.name.toLowerCase() === name.toLowerCase());
        if (!user) return send(res, 401, { error: 'مفيش حساب بالاسم ده' });
        if (hash(String(body.password || ''), user.salt) !== user.hash) {
            return send(res, 401, { error: 'كلمة السر غلط' });
        }
        if (user.status === 'rejected') return send(res, 403, { error: 'الطلب مرفوض' });
        if (user.status === 'suspended') return send(res, 403, { error: 'الحساب موقوف' });
        const t = token();
        db.sessions[t] = user.id;
        user.lastLogin = Date.now();
        save();
        return send(res, 200, { token: t, user: publicUser(user), tasks: db.settings.tasks });
    }

    if (route === 'GET /api/me') {
        const user = userFrom(req);
        if (!user) return send(res, 401, { error: 'مش مسجل' });
        const invited = db.users.filter((u) => u.invitedBy === user.code).map((u) => ({
            name: u.name,
            status: u.status,
            at: u.createdAt,
        }));
        return send(res, 200, { user: publicUser(user), tasks: db.settings.tasks, invited });
    }

    if (route === 'POST /api/earn') {
        const user = userFrom(req);
        if (!user) return send(res, 401, { error: 'مش مسجل' });
        if (user.status !== 'active') return send(res, 403, { error: 'الحساب لسه مستني الموافقة' });
        const task = db.settings.tasks.find((t) => t.id === String(body.taskId || ''));
        if (!task) return send(res, 404, { error: 'مهمة مش موجودة' });
        const itemId = body.itemId ? String(body.itemId) : null;
        const today = dayKey();
        if (task.dailyLimit > 0) {
            const counter = user.counts[task.id];
            const used = counter && counter.day === today ? counter.n : 0;
            if (used >= task.dailyLimit) return send(res, 429, { error: 'وصلت للحد النهاردة' });
            user.counts[task.id] = { day: today, n: used + 1 };
        } else if (itemId) {
            const key = `${task.id}:${itemId}`;
            if (user.claimed.includes(key)) return send(res, 409, { error: 'خدت نقاطها قبل كده' });
            user.claimed.push(key);
        }
        grant(user, task.diamonds, task.gold, task.title + (itemId ? ` · ${itemId}` : ''));
        save();
        return send(res, 200, { user: publicUser(user) });
    }

    if (route === 'GET /api/history') {
        const user = userFrom(req);
        if (!user) return send(res, 401, { error: 'مش مسجل' });
        return send(res, 200, { log: user.log });
    }

    /* ----- developer ----- */

    if (route === 'POST /api/dev/login') {
        if (!DEV_CODE) return send(res, 500, { error: 'حدد DEV_CODE على السيرفر الأول' });
        if (String(body.code || '') !== DEV_CODE) return send(res, 401, { error: 'الكود غلط' });
        const t = token();
        db.devSessions[t] = Date.now();
        save();
        return send(res, 200, { token: t });
    }

    if (url.pathname.startsWith('/api/dev/')) {
        if (!isDev(req)) return send(res, 401, { error: 'دخول المطور مطلوب' });
    }

    if (route === 'GET /api/dev/overview') {
        const pending = db.users.filter((u) => u.status === 'pending');
        return send(res, 200, {
            counts: {
                users: db.users.length,
                pending: pending.length,
                active: db.users.filter((u) => u.status === 'active').length,
            },
            pending: pending.map((u) => ({
                id: u.id,
                name: u.name,
                birth: u.birth,
                createdAt: u.createdAt,
                invitedBy: u.invitedBy,
            })),
            users: db.users.map(publicUser),
            settings: db.settings,
        });
    }

    if (route === 'POST /api/dev/decision') {
        const user = db.users.find((u) => u.id === String(body.userId || ''));
        if (!user) return send(res, 404, { error: 'مستخدم مش موجود' });
        const decision = body.decision === 'reject' ? 'rejected' : 'active';
        user.status = decision;
        if (decision === 'active' && !user.invitePaid && user.invitedBy) {
            const inviter = db.users.find((u) => u.code === user.invitedBy);
            if (inviter) {
                grant(inviter, db.settings.inviteDiamonds, db.settings.inviteGold, `دعوة صاحب: ${user.name}`);
                user.invitePaid = true;
            }
        }
        save();
        return send(res, 200, { ok: true });
    }

    if (route === 'PATCH /api/dev/user') {
        const user = db.users.find((u) => u.id === String(body.userId || ''));
        if (!user) return send(res, 404, { error: 'مستخدم مش موجود' });
        if (body.status) user.status = String(body.status);
        if (body.newPassword) {
            if (String(body.newPassword).length < 8) return send(res, 400, { error: 'كلمة السر قصيرة' });
            user.salt = newSalt();
            user.hash = hash(String(body.newPassword), user.salt);
        }
        if (typeof body.diamonds === 'number' || typeof body.gold === 'number') {
            grant(user, Number(body.diamonds) || 0, Number(body.gold) || 0, 'من المطور');
        }
        save();
        return send(res, 200, { user: publicUser(user) });
    }

    if (route === 'DELETE /api/dev/user') {
        db.users = db.users.filter((u) => u.id !== String(body.userId || ''));
        save();
        return send(res, 200, { ok: true });
    }

    if (route === 'PATCH /api/dev/settings') {
        if (body.tasks) db.settings.tasks = body.tasks;
        if (typeof body.inviteDiamonds === 'number') db.settings.inviteDiamonds = body.inviteDiamonds;
        if (typeof body.inviteGold === 'number') db.settings.inviteGold = body.inviteGold;
        if (body.appName) db.settings.appName = String(body.appName);
        save();
        return send(res, 200, { settings: db.settings });
    }

    /* ----- assistant: the only place the model key is used ----- */

    if (route === 'POST /api/assistant') {
        const user = userFrom(req);
        if (!user) return send(res, 401, { error: 'مش مسجل' });
        if (!MODEL_KEY) return send(res, 501, { error: 'مفيش مفتاح موديل على السيرفر' });
        const kind = String(body.kind || 'manage');
        const payload = body.payload || {};
        const prompt = [
            'انت مساعد كتابة محتوى لتطبيق OMYOU. اكتب بالعربي المصري، مختصر ومفيد.',
            `المهمة: ${kind}.`,
            `البيانات: ${JSON.stringify(payload)}`,
            'رد بـ JSON فيه الحقول المطلوبة بس، من غير كلام تاني.',
        ].join('\n');
        try {
            const response = await fetch(MODEL_URL, {
                method: 'POST',
                headers: { 'content-type': 'application/json', authorization: `Bearer ${MODEL_KEY}` },
                body: JSON.stringify({
                    model: MODEL_NAME,
                    messages: [{ role: 'user', content: prompt }],
                    temperature: 0.7,
                }),
            });
            const data = await response.json();
            const text = data && data.choices && data.choices[0] ? data.choices[0].message.content : '';
            return send(res, 200, { result: { text } });
        } catch (error) {
            return send(res, 502, { error: 'الموديل مش رد' });
        }
    }

    return send(res, 404, { error: 'مش موجود' });
}

load();
http.createServer((req, res) => {
    handle(req, res).catch((error) => send(res, 500, { error: 'خطأ في السيرفر' }));
}).listen(PORT, () => {
    console.log(`OMYOU server on ${PORT}`);
});
