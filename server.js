require("dotenv").config();
const express = require("express");
const session = require("express-session");
const PgSession = require("connect-pg-simple")(session);
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const crypto = require("crypto");
const path = require("path");

const app = express();
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === "production" ? { rejectUnauthorized: false } : false
});
const PORT = process.env.PORT || 10000;
const DEV_KEY = process.env.DEVELOPER_KEY;

if (!process.env.DATABASE_URL || !process.env.SESSION_SECRET || !DEV_KEY) {
  console.error("Set DATABASE_URL, SESSION_SECRET and DEVELOPER_KEY.");
  process.exit(1);
}

app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "30kb" }));
app.use(express.urlencoded({ extended: false, limit: "30kb" }));
app.use(session({
  store: new PgSession({ pool, tableName: "user_sessions", createTableIfMissing: true }),
  name: "rp.sid",
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax",
    maxAge: 1000 * 60 * 60 * 24 * 7
  }
}));

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false });
const adminLimiter = rateLimit({ windowMs: 60 * 1000, limit: 60, standardHeaders: true, legacyHeaders: false });
const q = (s, p=[]) => pool.query(s, p);
const fail = (res, code, message, status=400) => res.status(status).json({ error: code, message });
const cleanNick = n => typeof n === "string" ? n.trim() : "";
const validNick = n => /^[A-Z]?[a-z0-9_]{2,11}$/.test(n) && /^[A-Za-z0-9_]+$/.test(n) && n.length >= 3 && n.length <= 12;
const validKey = k => /^[A-Z0-9]{4}(?:-[A-Z0-9]{4}){2}$/.test(String(k || "").toUpperCase());
const makeKey = (alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") => {
  let out = "";
  for (let i=0;i<12;i++) out += alphabet[crypto.randomInt(alphabet.length)];
  return out.match(/.{1,4}/g).join("-");
};
const requireAuth = (req,res,next) => req.session.user ? next() : fail(res, 401, "Требуется вход", 401);
const requireAdmin = (req,res,next) => req.session.user?.role === "admin" ? next() : fail(res, 403, "Недостаточно прав", 403);
const logAdmin = async (admin, action) => q("INSERT INTO admin_logs(admin_nickname, action) VALUES($1,$2)", [admin, action]);

async function init() {
  await q(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY, nickname VARCHAR(12) UNIQUE NOT NULL,
      password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user',
      access_key TEXT, banned_until TIMESTAMPTZ, ban_reason TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), last_login TIMESTAMPTZ
    );
    CREATE TABLE IF NOT EXISTS access_keys (
      id BIGSERIAL PRIMARY KEY, key_value TEXT UNIQUE NOT NULL,
      developer BOOLEAN NOT NULL DEFAULT FALSE, expires_at TIMESTAMPTZ,
      used_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS binders (
      id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      category TEXT NOT NULL, content TEXT NOT NULL, created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS notes (
      id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      title TEXT NOT NULL, body TEXT NOT NULL DEFAULT '', created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS admin_logs (
      id BIGSERIAL PRIMARY KEY, admin_nickname TEXT NOT NULL, action TEXT NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS announcements (
      id BIGSERIAL PRIMARY KEY, message TEXT NOT NULL, created_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS user_sessions (
      sid varchar NOT NULL COLLATE "default", sess json NOT NULL, expire timestamp(6) NOT NULL,
      CONSTRAINT session_pkey PRIMARY KEY (sid)
    );
    CREATE INDEX IF NOT EXISTS IDX_session_expire ON user_sessions(expire);
  `);
  const dev = await q("SELECT id FROM access_keys WHERE key_value=$1", [DEV_KEY]);
  if (!dev.rowCount) await q("INSERT INTO access_keys(key_value,developer) VALUES($1,TRUE)", [DEV_KEY]);
}

app.get("/api/health", (req,res) => res.json({ ok: true }));
app.use(express.static(path.join(__dirname, "public")));

app.post("/api/register", authLimiter, async (req,res) => {
  try {
    const nickname = cleanNick(req.body.nickname), password = String(req.body.password ?? "");
    if (!validNick(nickname)) return fail(res,100,"Ошибка 100: Nickname заполнен неверно");
    if (password.length < 1 || password.length > 200) return fail(res,100,"Введите пароль");
    const hash = await bcrypt.hash(password, 12);
    const result = await q("INSERT INTO users(nickname,password_hash) VALUES($1,$2) ON CONFLICT DO NOTHING RETURNING id,nickname,role", [nickname,hash]);
    if (!result.rowCount) return fail(res,101,"Ошибка 101: Пользователь с таким Nickname уже существует");
    req.session.user = result.rows[0];
    res.json({ ok:true, user: result.rows[0] });
  } catch(e) { console.error(e); fail(res,500,"Не удалось зарегистрироваться",500); }
});

app.post("/api/login", authLimiter, async (req,res) => {
  try {
    const nickname = cleanNick(req.body.nickname), password = String(req.body.password ?? "");
    const r = await q("SELECT * FROM users WHERE nickname=$1", [nickname]);
    if (!r.rowCount) return fail(res,121,"Ошибка 121: Пользователя с таким Nickname не существует");
    const user = r.rows[0];
    if (user.banned_until && new Date(user.banned_until) > new Date()) return fail(res,102,"Ошибка 102: Пользователь был забанен",403);
    if (user.banned_until && new Date(user.banned_until) <= new Date()) await q("UPDATE users SET banned_until=NULL,ban_reason=NULL WHERE id=$1",[user.id]);
    if (!(await bcrypt.compare(password,user.password_hash))) return fail(res,120,"Ошибка 120: Неверный Rassword",401);
    await q("UPDATE users SET last_login=NOW() WHERE id=$1",[user.id]);
    req.session.user = { id:user.id, nickname:user.nickname, role:user.role };
    res.json({ ok:true, user:req.session.user, needsKey: user.role !== "admin" && !user.access_key });
  } catch(e) { console.error(e); fail(res,500,"Ошибка входа",500); }
});

app.get("/api/me", requireAuth, async (req,res) => {
  const r = await q("SELECT id,nickname,role,access_key FROM users WHERE id=$1",[req.session.user.id]);
  if (!r.rowCount) return req.session.destroy(()=>fail(res,401,"Сессия завершена",401));
  res.json({ user:r.rows[0], needsKey:r.rows[0].role !== "admin" && !r.rows[0].access_key });
});
app.post("/api/logout", (req,res) => req.session.destroy(()=>res.json({ok:true})));

app.post("/api/activate", requireAuth, async (req,res) => {
  const key = String(req.body.key || "").toUpperCase();
  if (!validKey(key)) return fail(res,131,"Ошибка 131: Данного ключа не существует.");
  try {
    const result = await pool.query("SELECT * FROM access_keys WHERE key_value=$1 FOR UPDATE",[key]);
    if (!result.rowCount) return fail(res,131,"Ошибка 131: Данного ключа не существует.");
    const k = result.rows[0];
    if (k.expires_at && new Date(k.expires_at) < new Date()) return fail(res,130,"Ошибка 130: Ключ просрочен");
    if (!k.developer && k.used_by && Number(k.used_by) !== Number(req.session.user.id)) return fail(res,131,"Ошибка 131: Данного ключа не существует.");
    await q("UPDATE users SET access_key=$1,role=$2 WHERE id=$3",[key,k.developer?"admin":"user",req.session.user.id]);
    if (!k.developer) await q("UPDATE access_keys SET used_by=$1 WHERE id=$2",[req.session.user.id,k.id]);
    req.session.user.role = k.developer ? "admin" : "user";
    res.json({ok:true,admin:k.developer});
  } catch(e) { console.error(e); fail(res,500,"Не удалось активировать ключ",500); }
});

app.get("/api/data", requireAuth, async (req,res) => {
  const [b,n,a] = await Promise.all([
    q("SELECT id,category,content FROM binders WHERE user_id=$1 ORDER BY id DESC",[req.session.user.id]),
    q("SELECT id,title,body,updated_at FROM notes WHERE user_id=$1 ORDER BY updated_at DESC",[req.session.user.id]),
    q("SELECT id,message,created_at FROM announcements ORDER BY id DESC LIMIT 10")
  ]);
  res.json({binders:b.rows,notes:n.rows,announcements:a.rows});
});
app.post("/api/binders", requireAuth, async (req,res) => {
  const category=String(req.body.category||""), content=String(req.body.content||"").trim();
  if (!category || !content || content.length>5000) return fail(res,400,"Заполните биндер (до 5000 символов)");
  const r=await q("INSERT INTO binders(user_id,category,content) VALUES($1,$2,$3) RETURNING id,category,content",[req.session.user.id,category,content]);
  res.json(r.rows[0]);
});
app.put("/api/binders/:id", requireAuth, async (req,res) => {
  const content=String(req.body.content||"").trim();
  const r=await q("UPDATE binders SET content=$1 WHERE id=$2 AND user_id=$3 RETURNING id,category,content",[content,req.params.id,req.session.user.id]);
  if(!r.rowCount) return fail(res,404,"Биндер не найден",404); res.json(r.rows[0]);
});
app.delete("/api/binders/:id", requireAuth, async (req,res) => {
  await q("DELETE FROM binders WHERE id=$1 AND user_id=$2",[req.params.id,req.session.user.id]); res.json({ok:true});
});
app.post("/api/notes", requireAuth, async (req,res) => {
  const title=String(req.body.title||"").trim(), body=String(req.body.body||"");
  if(!title || title.length>160 || body.length>20000) return fail(res,400,"Укажите заголовок (до 160 символов)");
  const r=await q("INSERT INTO notes(user_id,title,body) VALUES($1,$2,$3) RETURNING id,title,body,updated_at",[req.session.user.id,title,body]); res.json(r.rows[0]);
});
app.put("/api/notes/:id", requireAuth, async (req,res) => {
  const title=String(req.body.title||"").trim(), body=String(req.body.body||"");
  const r=await q("UPDATE notes SET title=$1,body=$2,updated_at=NOW() WHERE id=$3 AND user_id=$4 RETURNING id,title,body,updated_at",[title,body,req.params.id,req.session.user.id]);
  if(!r.rowCount) return fail(res,404,"Заметка не найдена",404); res.json(r.rows[0]);
});
app.delete("/api/notes/:id", requireAuth, async (req,res) => { await q("DELETE FROM notes WHERE id=$1 AND user_id=$2",[req.params.id,req.session.user.id]); res.json({ok:true}); });

app.get("/api/admin/overview", requireAuth, requireAdmin, adminLimiter, async (req,res) => {
  const [users,keys,bans,logs,msgs] = await Promise.all([
    q("SELECT id,nickname,role,access_key,last_login,banned_until FROM users ORDER BY id DESC"),
    q("SELECT id,key_value,developer,expires_at,used_by,created_at FROM access_keys ORDER BY id DESC"),
    q("SELECT id,nickname,banned_until,ban_reason FROM users WHERE banned_until>NOW()"),
    q("SELECT id,admin_nickname,action,created_at FROM admin_logs ORDER BY id DESC LIMIT 200"),
    q("SELECT id,message,created_at FROM announcements ORDER BY id DESC")
  ]);
  res.json({users:users.rows,keys:keys.rows,bans:bans.rows,logs:logs.rows,messages:msgs.rows});
});
app.post("/api/admin/keys", requireAuth, requireAdmin, adminLimiter, async (req,res) => {
  const count=Math.max(1,Math.min(200,Number(req.body.count)||1));
  const developer=!!req.body.developer;
  const alphabet=String(req.body.alphabet||"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789").toUpperCase().replace(/[^A-Z0-9]/g,"");
  if(alphabet.length<2) return fail(res,400,"Алфавит должен содержать минимум два символа");
  const keys=[];
  for(let i=0;i<count;i++){
    let key=makeKey(alphabet);
    while((await q("SELECT id FROM access_keys WHERE key_value=$1",[key])).rowCount) key=makeKey(alphabet);
    await q("INSERT INTO access_keys(key_value,developer) VALUES($1,$2)",[key,developer]);
    keys.push(key);
  }
  await logAdmin(req.session.user.nickname,`Создание ${count} ${developer?"ключей разработчика":"ключей"}`);
  res.json({keys});
});
app.delete("/api/admin/keys/:id", requireAuth, requireAdmin, adminLimiter, async (req,res) => {
  await q("DELETE FROM access_keys WHERE id=$1 AND developer=FALSE AND used_by IS NULL",[req.params.id]);
  await logAdmin(req.session.user.nickname,"Удаление неиспользованного ключа");
  res.json({ok:true});
});
app.post("/api/admin/users/:id/ban", requireAuth, requireAdmin, adminLimiter, async (req,res) => {
  const raw=String(req.body.duration||"").trim(), reason=String(req.body.reason||"").slice(0,500);
  let until=null;
  if(raw.toLowerCase()!=="perm"){
    const matches=[...raw.matchAll(/(\d+)\s*(d|h|m|s)/gi)];
    if(!matches.length || matches.map(x=>x[0]).join("").replace(/\s/g,"")!==raw.replace(/\s/g,"")) return fail(res,400,"Формат: Perm, 7d, 2h 30m");
    let seconds=0; for(const m of matches){ const v=Number(m[1]); seconds+=v*({d:86400,h:3600,m:60,s:1}[m[2].toLowerCase()]); }
    if(seconds<1 || seconds>315360000) return fail(res,400,"Недопустимый срок");
    until=new Date(Date.now()+seconds*1000);
  } else until=new Date("9999-12-31T23:59:59Z");
  const r=await q("UPDATE users SET banned_until=$1,ban_reason=$2,access_key=NULL WHERE id=$3 AND role<>'admin' RETURNING nickname",[until,reason,req.params.id]);
  if(!r.rowCount) return fail(res,404,"Пользователь не найден или это администратор",404);
  await logAdmin(req.session.user.nickname,`Бан ${r.rows[0].nickname}: ${raw}`);
  res.json({ok:true});
});
app.post("/api/admin/users/:id/unban", requireAuth, requireAdmin, adminLimiter, async (req,res) => {
  await q("UPDATE users SET banned_until=NULL,ban_reason=NULL WHERE id=$1",[req.params.id]);
  await logAdmin(req.session.user.nickname,"Разбан пользователя"); res.json({ok:true});
});
app.delete("/api/admin/users/:id", requireAuth, requireAdmin, adminLimiter, async (req,res) => {
  const r=await q("SELECT nickname FROM users WHERE id=$1 AND role<>'admin'",[req.params.id]);
  if(!r.rowCount) return fail(res,404,"Пользователь не найден",404);
  await q("DELETE FROM users WHERE id=$1",[req.params.id]);
  await logAdmin(req.session.user.nickname,`Удаление аккаунта ${r.rows[0].nickname}`); res.json({ok:true});
});
app.post("/api/admin/users/:id/reset-key", requireAuth, requireAdmin, adminLimiter, async (req,res) => {
  const r=await q("UPDATE users SET access_key=NULL,role='user' WHERE id=$1 AND role<>'admin' RETURNING nickname",[req.params.id]);
  if(!r.rowCount) return fail(res,404,"Пользователь не найден",404);
  await q("UPDATE access_keys SET used_by=NULL WHERE used_by=$1",[req.params.id]);
  await logAdmin(req.session.user.nickname,`Сброс ключа ${r.rows[0].nickname}`); res.json({ok:true});
});
app.post("/api/admin/messages", requireAuth, requireAdmin, adminLimiter, async (req,res) => {
  const message=String(req.body.message||"").trim();
  if(!message || message.length>1000) return fail(res,400,"Сообщение: 1-1000 символов");
  const r=await q("INSERT INTO announcements(message) VALUES($1) RETURNING *",[message]);
  await logAdmin(req.session.user.nickname,"Публикация сообщения"); res.json(r.rows[0]);
});
app.put("/api/admin/messages/:id", requireAuth, requireAdmin, adminLimiter, async (req,res) => {
  const r=await q("UPDATE announcements SET message=$1 WHERE id=$2 RETURNING *",[String(req.body.message||"").slice(0,1000),req.params.id]);
  if(!r.rowCount) return fail(res,404,"Сообщение не найдено",404); await logAdmin(req.session.user.nickname,"Изменение сообщения"); res.json(r.rows[0]);
});
app.delete("/api/admin/messages/:id", requireAuth, requireAdmin, adminLimiter, async (req,res) => {
  await q("DELETE FROM announcements WHERE id=$1",[req.params.id]); await logAdmin(req.session.user.nickname,"Удаление сообщения"); res.json({ok:true});
});

app.get("*", (req,res) => res.sendFile(path.join(__dirname,"public","index.html")));
init().then(()=>app.listen(PORT,()=>console.log(`RP-Helper listening on ${PORT}`))).catch(e=>{console.error(e);process.exit(1);});
