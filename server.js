'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const express = require('express');
const session = require('express-session');
const rateLimit = require('express-rate-limit');
const helmet = require('helmet');
const bcrypt = require('bcryptjs');
const Database = require('better-sqlite3');

const app = express();
const isProduction = process.env.NODE_ENV === 'production';
const port = Number(process.env.PORT) || 3000;
const dbPath = path.resolve(process.env.DATABASE_PATH || './data/mini-oj.sqlite');

if (isProduction && (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32)) {
    throw new Error('Production requires SESSION_SECRET with at least 32 characters.');
}
if (isProduction && !process.env.APP_ORIGIN) {
    throw new Error('Production requires APP_ORIGIN, for example https://oj.example.com.');
}
const sessionSecret = process.env.SESSION_SECRET || crypto.randomBytes(48).toString('hex');
if (!process.env.SESSION_SECRET) {
    console.warn('SESSION_SECRET not set; using a temporary development secret. Set it in production.');
}

fs.mkdirSync(path.dirname(dbPath), { recursive: true });
const db = new Database(dbPath);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.exec(`
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL,
        username_key TEXT NOT NULL UNIQUE,
        password_hash TEXT NOT NULL,
        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
    );
    CREATE TABLE IF NOT EXISTS sessions (
        sid TEXT PRIMARY KEY,
        session TEXT NOT NULL,
        expires_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS sessions_expires_at_idx ON sessions (expires_at);
`);

// A small express-session store backed by the same SQLite database as user accounts.
class SQLiteSessionStore extends session.Store {
    get(sid, callback) {
        try {
            const row = db.prepare('SELECT session, expires_at FROM sessions WHERE sid = ?').get(sid);
            if (!row) return callback(null, null);
            if (row.expires_at <= Date.now()) {
                db.prepare('DELETE FROM sessions WHERE sid = ?').run(sid);
                return callback(null, null);
            }
            callback(null, JSON.parse(row.session));
        } catch (error) { callback(error); }
    }

    set(sid, value, callback = () => {}) {
        try {
            const expiresAt = value.cookie && value.cookie.expires
                ? new Date(value.cookie.expires).getTime()
                : Date.now() + 24 * 60 * 60 * 1000;
            db.prepare(`INSERT INTO sessions (sid, session, expires_at) VALUES (?, ?, ?)
                ON CONFLICT(sid) DO UPDATE SET session = excluded.session, expires_at = excluded.expires_at`)
                .run(sid, JSON.stringify(value), expiresAt);
            callback(null);
        } catch (error) { callback(error); }
    }

    destroy(sid, callback = () => {}) {
        try { db.prepare('DELETE FROM sessions WHERE sid = ?').run(sid); callback(null); }
        catch (error) { callback(error); }
    }

    touch(sid, value, callback = () => {}) {
        try {
            const expiresAt = value.cookie && value.cookie.expires
                ? new Date(value.cookie.expires).getTime()
                : Date.now() + 24 * 60 * 60 * 1000;
            db.prepare('UPDATE sessions SET expires_at = ? WHERE sid = ?').run(expiresAt, sid);
            callback(null);
        } catch (error) { callback(error); }
    }
}

if (isProduction) app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '10kb', strict: true }));
app.use((req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
});
app.use(session({
    name: 'mini_oj.sid',
    secret: sessionSecret,
    store: new SQLiteSessionStore(),
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        secure: isProduction,
        sameSite: 'strict',
        maxAge: 24 * 60 * 60 * 1000,
        path: '/'
    }
}));

// Mutating endpoints require a same-origin browser request; no permissive CORS is enabled.
function requireSameOrigin(req, res, next) {
    const origin = req.get('Origin');
    if (!origin) return res.status(403).json({ error: '缺少请求来源信息，请刷新页面后重试。' });
    let expectedOrigin;
    try {
        expectedOrigin = process.env.APP_ORIGIN
            ? new URL(process.env.APP_ORIGIN).origin
            : `${req.protocol}://${req.get('host')}`;
        if (new URL(origin).origin !== expectedOrigin) {
            return res.status(403).json({ error: '请求来源不受允许。' });
        }
    } catch (_) {
        return res.status(403).json({ error: '请求来源无效。' });
    }
    next();
}

const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 10,
    standardHeaders: 'draft-7',
    legacyHeaders: false,
    message: { error: '操作过于频繁，请 15 分钟后重试。' }
});
const userByKey = db.prepare('SELECT id, username, password_hash FROM users WHERE username_key = ?');
const createUser = db.prepare('INSERT INTO users (username, username_key, password_hash) VALUES (?, ?, ?)');

app.get('/api/health', (_req, res) => res.json({ status: 'ok' }));

app.get('/api/auth/me', (req, res) => {
    if (!req.session.user) return res.status(401).json({ authenticated: false });
    res.json({ authenticated: true, user: { id: req.session.user.id, username: req.session.user.username } });
});

app.post('/api/auth/register', authLimiter, requireSameOrigin, async (req, res, next) => {
    try {
        const username = typeof req.body.username === 'string' ? req.body.username.trim() : '';
        const password = typeof req.body.password === 'string' ? req.body.password : '';
        if (!/^[\p{L}\p{N}_-]{2,20}$/u.test(username)) {
            return res.status(400).json({ error: '用户名需为 2–20 个中英文字符、数字、下划线或连字符。' });
        }
        if (Buffer.byteLength(password, 'utf8') < 10 || Buffer.byteLength(password, 'utf8') > 72) {
            return res.status(400).json({ error: '密码需为 10–72 字节。' });
        }
        const key = username.toLowerCase();
        if (userByKey.get(key)) return res.status(409).json({ error: '该用户名已被注册。' });
        const passwordHash = await bcrypt.hash(password, 12);
        let result;
        try { result = createUser.run(username, key, passwordHash); }
        catch (error) {
            if (error.code === 'SQLITE_CONSTRAINT_UNIQUE') return res.status(409).json({ error: '该用户名已被注册。' });
            throw error;
        }
        req.session.regenerate((error) => {
            if (error) return next(error);
            req.session.user = { id: Number(result.lastInsertRowid), username };
            req.session.save((saveError) => {
                if (saveError) return next(saveError);
                res.status(201).json({ authenticated: true, user: req.session.user });
            });
        });
    } catch (error) { next(error); }
});

app.post('/api/auth/login', authLimiter, requireSameOrigin, async (req, res, next) => {
    try {
        const username = typeof req.body.username === 'string' ? req.body.username.trim() : '';
        const password = typeof req.body.password === 'string' ? req.body.password : '';
        if (!username || !password || Buffer.byteLength(password, 'utf8') > 72) {
            return res.status(400).json({ error: '请输入有效的用户名和密码。' });
        }
        const user = userByKey.get(username.toLowerCase());
        const hashToCheck = user ? user.password_hash : '$2a$12$C6UzMDM.H6dfI/f/IKcEe.9Jv4JxQ2QFQv8N7u/0d6To6fX6aX7q6';
        const valid = await bcrypt.compare(password, hashToCheck);
        if (!user || !valid) return res.status(401).json({ error: '用户名或密码不正确。' });
        req.session.regenerate((error) => {
            if (error) return next(error);
            req.session.user = { id: user.id, username: user.username };
            req.session.save((saveError) => {
                if (saveError) return next(saveError);
                res.json({ authenticated: true, user: req.session.user });
            });
        });
    } catch (error) { next(error); }
});

app.post('/api/auth/logout', requireSameOrigin, (req, res, next) => {
    req.session.destroy((error) => {
        if (error) return next(error);
        res.clearCookie('mini_oj.sid', { httpOnly: true, secure: isProduction, sameSite: 'strict', path: '/' });
        res.status(204).end();
    });
});

// Serve only known public files; never expose the database, environment files, or server source.
const publicFiles = new Map([
    ['/', 'index.html'], ['/index.html', 'index.html'], ['/problems.html', 'problems.html'],
    ['/rank.html', 'rank.html'], ['/discuss.html', 'discuss.html'], ['/auth.html', 'auth.html'],
    ['/problem.html', 'problem.html'], ['/auth.js', 'auth.js']
]);
app.get([...publicFiles.keys()], (req, res, next) => {
    const file = publicFiles.get(req.path);
    if (!file) return next();
    res.sendFile(path.join(__dirname, file), (error) => { if (error) next(error); });
});
app.use((_req, res) => res.status(404).json({ error: '页面或接口不存在。' }));
app.use((error, _req, res, _next) => {
    console.error(error);
    if (res.headersSent) return;
    res.status(500).json({ error: '服务器暂时不可用，请稍后重试。' });
});

const cleanup = setInterval(() => {
    try { db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(Date.now()); }
    catch (error) { console.error('Session cleanup failed:', error); }
}, 60 * 60 * 1000);
cleanup.unref();

const server = app.listen(port, () => console.log(`Mini OJ listening on port ${port}`));
function shutdown() {
    server.close(() => { db.close(); process.exit(0); });
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
