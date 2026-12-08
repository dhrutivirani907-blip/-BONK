require("dotenv").config();

const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const { Pool } = require("pg");
const crypto = require("crypto");
const path = require("path");

const app = express();
// Render runs Express behind a reverse proxy; trust the single proxy hop
// so express-rate-limit can read the client IP safely.
app.set("trust proxy", 1);
const PORT_VALUE = Number(process.env.PORT);
const PORT = Number.isInteger(PORT_VALUE) && PORT_VALUE > 0 ? PORT_VALUE : 3000;
const BOT_TOKEN = process.env.BOT_TOKEN || "";
const DATABASE_URL = process.env.DATABASE_URL || "";
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "";
const ADMIN_TELEGRAM_ID = String(process.env.ADMIN_TELEGRAM_ID || "");
const BOT_USERNAME = (process.env.BOT_USERNAME || "BonkRewardHubBot").replace(/^@/, "");
const SUPPORT_USERNAME = (process.env.SUPPORT_USERNAME || "BonkersHub").replace(/^@/, "");
const PAYMENT_CHANNEL_RAW = String(process.env.PAYMENT_CHANNEL_ID || "@BONKPAYMET").trim();
const PAYMENT_CHANNEL_ID = PAYMENT_CHANNEL_RAW.replace(/^https?:\/\/(?:www\.)?t\.me\//i, "").replace(/\/$/, "").replace(/^@?/, "@");
const ADS_URL_RAW = "https://uplcm.com/4/12450142";
let ADS_URL;
try {
  const parsedAdsUrl = new URL(ADS_URL_RAW);
  if (parsedAdsUrl.protocol !== "https:") throw new Error("ADS_URL must use HTTPS.");
  ADS_URL = parsedAdsUrl.href;
} catch (error) {
  throw new Error(`Invalid ADS_URL environment variable: ${error.message}`);
}
const WEBAPP_URL = process.env.WEBAPP_URL || "";
const BONK_CONTRACT = process.env.BONK_CONTRACT || "";
const AD_WAIT_SECONDS = Math.max(15, Number(process.env.AD_WAIT_SECONDS || 15));
const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: process.env.PGSSLMODE === "disable" ? false : { rejectUnauthorized: false }
});

const allowedOrigins = new Set([
  "https://dhrutivirani907-blip.github.io",
  "https://bonk-n28u.onrender.com"
]);
app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (!origin || allowedOrigins.has(origin)) {
    if (origin) res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type, X-Telegram-Init-Data, X-Admin-Token");
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    res.setHeader("Access-Control-Max-Age", "86400");
  }
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));
app.use(express.static(path.join(__dirname), { index: false }));
app.use("/api/", rateLimit({ windowMs: 60 * 1000, limit: 100, standardHeaders: true, legacyHeaders: false }));

const adminSessions = new Map();

function randomCode() {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  let out = "";
  for (let i = 0; i < 12; i++) out += chars[crypto.randomInt(chars.length)];
  return "BC" + out;
}
function safeEqual(a, b) {
  const aa = Buffer.from(String(a || ""));
  const bb = Buffer.from(String(b || ""));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}
function validateTelegramInitData(initData) {
  if (!BOT_TOKEN || !initData) return null;
  const params = new URLSearchParams(initData);
  const hash = params.get("hash");
  if (!hash) return null;
  params.delete("hash");
  const authDate = Number(params.get("auth_date") || 0);
  if (!authDate || Math.abs(Date.now() / 1000 - authDate) > 86400) return null;
  const dataCheckString = [...params.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${v}`)
    .join("\n");
  const secretKey = crypto.createHmac("sha256", "WebAppData").update(BOT_TOKEN).digest();
  const calculated = crypto.createHmac("sha256", secretKey).update(dataCheckString).digest("hex");
  if (!safeEqual(calculated, hash)) return null;
  try {
    return {
      user: JSON.parse(params.get("user") || "null"),
      startParam: params.get("start_param") || ""
    };
  } catch {
    return null;
  }
}
async function telegramAuth(req, res, next) {
  const initData = req.headers["x-telegram-init-data"] || req.body?.initData;
  const valid = validateTelegramInitData(initData);
  if (!valid?.user?.id) return res.status(401).json({ error: "Open this app inside Telegram to continue." });
  req.tgUser = valid.user;
  // Telegram's signed initData start_param is preferred. The WebApp SDK fallback
  // supports Telegram clients that expose it through initDataUnsafe only; it can
  // only attribute a real, Telegram-authenticated new account and cannot mint users.
  const bodyStartParam = String(req.body?.startParam || "").trim();
  req.startParam = valid.startParam || (/^ref_\d{1,20}$/.test(bodyStartParam) ? bodyStartParam : "");
  next();
}
function adminAuth(req, res, next) {
  const token = req.headers["x-admin-token"];
  if (!token || !adminSessions.has(token)) return res.status(401).json({ error: "Admin login required." });
  req.admin = true;
  next();
}
async function botSendMessage(chat_id, text, extra = {}) {
  if (!BOT_TOKEN) throw new Error("BOT_TOKEN is not configured");
  const response = await fetch(`https://api.telegram.org/bot${BOT_TOKEN}/sendMessage`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ chat_id, text, parse_mode: "HTML", ...extra })
  });
  const data = await response.json();
  if (!data.ok) throw new Error(data.description || "Telegram sendMessage failed");
  return data;
}
async function initDb() {
  if (!DATABASE_URL) throw new Error("DATABASE_URL is missing");
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      telegram_id BIGINT UNIQUE NOT NULL,
      username TEXT,
      first_name TEXT,
      user_code TEXT UNIQUE NOT NULL,
      balance BIGINT NOT NULL DEFAULT 0,
      total_ads INTEGER NOT NULL DEFAULT 0,
      total_earned BIGINT NOT NULL DEFAULT 0,
      referral_count INTEGER NOT NULL DEFAULT 0,
      referral_earned BIGINT NOT NULL DEFAULT 0,
      referred_by BIGINT REFERENCES users(telegram_id),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS ad_sessions (
      id UUID PRIMARY KEY,
      telegram_id BIGINT NOT NULL REFERENCES users(telegram_id) ON DELETE CASCADE,
      started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      claimed_at TIMESTAMPTZ
    );
    CREATE TABLE IF NOT EXISTS withdrawal_ad_gates (
      telegram_id BIGINT PRIMARY KEY REFERENCES users(telegram_id) ON DELETE CASCADE,
      ads_count INTEGER NOT NULL DEFAULT 0 CHECK (ads_count BETWEEN 0 AND 9),
      unlock_until TIMESTAMPTZ
    );
    CREATE TABLE IF NOT EXISTS withdrawal_ad_sessions (
      id UUID PRIMARY KEY,
      telegram_id BIGINT NOT NULL REFERENCES users(telegram_id) ON DELETE CASCADE,
      started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      claimed_at TIMESTAMPTZ
    );
    CREATE TABLE IF NOT EXISTS tasks (
      id BIGSERIAL PRIMARY KEY,
      title TEXT NOT NULL,
      url TEXT NOT NULL,
      reward BIGINT NOT NULL DEFAULT 500,
      active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS task_claims (
      id BIGSERIAL PRIMARY KEY,
      task_id BIGINT NOT NULL REFERENCES tasks(id),
      telegram_id BIGINT NOT NULL REFERENCES users(telegram_id) ON DELETE CASCADE,
      claimed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE(task_id, telegram_id)
    );
    CREATE TABLE IF NOT EXISTS withdrawals (
      id BIGSERIAL PRIMARY KEY,
      telegram_id BIGINT NOT NULL REFERENCES users(telegram_id),
      user_code TEXT NOT NULL,
      address TEXT NOT NULL,
      amount BIGINT NOT NULL,
      status TEXT NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING','COMPLETED','REJECTED')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
}
async function getOrCreateUser(tg, startParam) {
  const telegramId = String(tg.id);
  const cleanStartParam = String(startParam || "").trim();
  const match = /^ref_(\d{1,20})$/.exec(cleanStartParam);
  const requestedReferrer = match && match[1] !== telegramId ? match[1] : null;
  const client = await pool.connect();
  try {
    await client.query("BEGIN");

    // Existing Telegram accounts are never counted or rewarded again.
    const existing = await client.query(
      "SELECT * FROM users WHERE telegram_id=$1 FOR UPDATE",
      [telegramId]
    );
    if (existing.rowCount) {
      await client.query(
        "UPDATE users SET username=$2, first_name=$3 WHERE telegram_id=$1",
        [telegramId, tg.username || null, tg.first_name || null]
      );
      const refreshed = await client.query("SELECT * FROM users WHERE telegram_id=$1", [telegramId]);
      await client.query("COMMIT");
      return refreshed.rows[0];
    }

    let referrer = null;
    if (requestedReferrer) {
      const ref = await client.query(
        "SELECT telegram_id FROM users WHERE telegram_id=$1 FOR UPDATE",
        [requestedReferrer]
      );
      if (ref.rowCount) referrer = ref.rows[0].telegram_id;
    }

    let user = null;
    let createdNewUser = false;
    for (let tries = 0; tries < 5; tries++) {
      const code = randomCode();
      try {
        const inserted = await client.query(
          `INSERT INTO users (telegram_id,username,first_name,user_code,referred_by)
           VALUES ($1,$2,$3,$4,$5)
           ON CONFLICT (telegram_id) DO NOTHING
           RETURNING *`,
          [telegramId, tg.username || null, tg.first_name || null, code, referrer]
        );
        if (inserted.rowCount) {
          user = inserted.rows[0];
          createdNewUser = true;
          break;
        }
        // Another simultaneous auth request created this same Telegram user.
        const concurrent = await client.query("SELECT * FROM users WHERE telegram_id=$1", [telegramId]);
        if (concurrent.rowCount) {
          user = concurrent.rows[0];
          break;
        }
      } catch (e) {
        if (e.code !== "23505" || tries === 4) throw e;
      }
    }
    if (!user) throw new Error("Could not create your account. Please reopen the app.");

    // Only the request that actually inserted a brand-new user can award a referral.
    // This update is in the same transaction as the insert, preventing duplicate rewards.
    if (createdNewUser && referrer && user.referred_by) {
      await client.query(
        `UPDATE users
         SET balance=balance+1000,
             total_earned=total_earned+1000,
             referral_count=referral_count+1,
             referral_earned=referral_earned+1000
         WHERE telegram_id=$1`,
        [referrer]
      );
    }

    await client.query("COMMIT");
    return user;
  } catch (e) {
    await client.query("ROLLBACK");
    throw e;
  } finally {
    client.release();
  }
}
function userView(u) {
  return {
    userId: u.user_code,
    balance: Number(u.balance),
    totalAds: Number(u.total_ads),
    totalEarned: Number(u.total_earned),
    referralCount: Number(u.referral_count),
    referralEarned: Number(u.referral_earned),
    support: `https://t.me/${SUPPORT_USERNAME}`,
    botUsername: BOT_USERNAME,
    referralLink: `https://t.me/${BOT_USERNAME}?startapp=ref_${u.telegram_id}`,
    adWaitSeconds: AD_WAIT_SECONDS
  };
}

app.get("/", (req, res) => res.sendFile(path.join(__dirname, "index.html")));
app.get("/admin", (req, res) => res.sendFile(path.join(__dirname, "index.html")));
app.get("/health", (req, res) => res.json({ ok: true }));

app.post("/api/auth", telegramAuth, async (req, res) => {
  try {
    const user = await getOrCreateUser(req.tgUser, req.startParam);
    res.json({ user: userView(user), tasks: (await pool.query("SELECT id,title,url,reward FROM tasks WHERE active=true ORDER BY id DESC")).rows });
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: "Could not load account." });
  }
});

app.get("/api/me", telegramAuth, async (req, res) => {
  const q = await pool.query("SELECT * FROM users WHERE telegram_id=$1", [String(req.tgUser.id)]);
  if (!q.rowCount) return res.status(404).json({ error: "Account not found. Reopen the app." });
  const tasks = await pool.query(
    `SELECT t.id,t.title,t.url,t.reward, (tc.id IS NOT NULL) AS claimed
     FROM tasks t LEFT JOIN task_claims tc ON tc.task_id=t.id AND tc.telegram_id=$1
     WHERE t.active=true ORDER BY t.id DESC`, [String(req.tgUser.id)]
  );
  const withdrawals = await pool.query("SELECT id,address,amount,status,created_at FROM withdrawals WHERE telegram_id=$1 ORDER BY id DESC LIMIT 20", [String(req.tgUser.id)]);
  res.json({ user: userView(q.rows[0]), tasks: tasks.rows, withdrawals: withdrawals.rows });
});

app.post("/api/ads/start", telegramAuth, async (req, res) => {
  const sessionId = crypto.randomUUID();
  await pool.query("INSERT INTO ad_sessions(id,telegram_id) VALUES($1,$2)", [sessionId, String(req.tgUser.id)]);
  res.json({ sessionId, url: ADS_URL, waitSeconds: AD_WAIT_SECONDS });
});
app.post("/api/ads/claim", telegramAuth, async (req, res) => {
  const sessionId = String(req.body.sessionId || "");
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const s = await client.query("SELECT * FROM ad_sessions WHERE id=$1 AND telegram_id=$2 FOR UPDATE", [sessionId, String(req.tgUser.id)]);
    if (!s.rowCount) throw new Error("Invalid ad session.");
    if (s.rows[0].claimed_at) throw new Error("This ad reward has already been claimed.");
    const elapsed = (Date.now() - new Date(s.rows[0].started_at).getTime()) / 1000;
    if (elapsed < AD_WAIT_SECONDS) throw new Error(`Please watch the ad for at least ${AD_WAIT_SECONDS} seconds.`);
    await client.query("UPDATE ad_sessions SET claimed_at=NOW() WHERE id=$1", [sessionId]);
    await client.query("UPDATE users SET balance=balance+120,total_ads=total_ads+1,total_earned=total_earned+120 WHERE telegram_id=$1", [String(req.tgUser.id)]);
    const u = await client.query("SELECT * FROM users WHERE telegram_id=$1", [String(req.tgUser.id)]);
    await client.query("COMMIT");
    res.json({ ok: true, reward: 120, user: userView(u.rows[0]) });
  } catch (e) {
    await client.query("ROLLBACK");
    res.status(400).json({ error: e.message || "Could not claim reward." });
  } finally {
    client.release();
  }
});

app.post("/api/tasks/:id/claim", telegramAuth, async (req, res) => {
  const taskId = Number(req.params.id);
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const task = await client.query("SELECT * FROM tasks WHERE id=$1 AND active=true", [taskId]);
    if (!task.rowCount) throw new Error("Task is unavailable.");
    await client.query("INSERT INTO task_claims(task_id,telegram_id) VALUES($1,$2)", [taskId, String(req.tgUser.id)]);
    await client.query("UPDATE users SET balance=balance+$2,total_earned=total_earned+$2 WHERE telegram_id=$1", [String(req.tgUser.id), task.rows[0].reward]);
    const u = await client.query("SELECT * FROM users WHERE telegram_id=$1", [String(req.tgUser.id)]);
    await client.query("COMMIT");
    res.json({ ok: true, reward: Number(task.rows[0].reward), user: userView(u.rows[0]) });
  } catch (e) {
    await client.query("ROLLBACK");
    res.status(400).json({ error: e.code === "23505" ? "You have already claimed this task." : e.message });
  } finally {
    client.release();
  }
});

app.get("/api/withdrawal-gate", telegramAuth, async (req, res) => {
  const telegramId = String(req.tgUser.id);
  await pool.query("INSERT INTO withdrawal_ad_gates(telegram_id) VALUES($1) ON CONFLICT (telegram_id) DO NOTHING", [telegramId]);
  const q = await pool.query("SELECT ads_count,unlock_until FROM withdrawal_ad_gates WHERE telegram_id=$1", [telegramId]);
  const row = q.rows[0];
  if (row.unlock_until && new Date(row.unlock_until).getTime() <= Date.now()) {
    await pool.query("UPDATE withdrawal_ad_gates SET ads_count=0,unlock_until=NULL WHERE telegram_id=$1", [telegramId]);
    return res.json({ adsCount: 0, unlockUntil: null, unlocked: false });
  }
  res.json({ adsCount: Number(row.ads_count), unlockUntil: row.unlock_until, unlocked: !!row.unlock_until });
});
app.post("/api/withdrawal-gate/start", telegramAuth, async (req, res) => {
  const telegramId = String(req.tgUser.id);
  await pool.query("INSERT INTO withdrawal_ad_gates(telegram_id) VALUES($1) ON CONFLICT (telegram_id) DO NOTHING", [telegramId]);
  const gate = await pool.query("SELECT * FROM withdrawal_ad_gates WHERE telegram_id=$1", [telegramId]);
  if (gate.rows[0].unlock_until && new Date(gate.rows[0].unlock_until).getTime() > Date.now()) return res.status(400).json({ error: "Withdrawal is already unlocked." });
  if (gate.rows[0].unlock_until) await pool.query("UPDATE withdrawal_ad_gates SET ads_count=0,unlock_until=NULL WHERE telegram_id=$1", [telegramId]);
  const sessionId = crypto.randomUUID();
  await pool.query("INSERT INTO withdrawal_ad_sessions(id,telegram_id) VALUES($1,$2)", [sessionId, telegramId]);
  res.json({ sessionId, url: ADS_URL, waitSeconds: 15 });
});
app.post("/api/withdrawal-gate/claim", telegramAuth, async (req, res) => {
  const sessionId = String(req.body.sessionId || "");
  const telegramId = String(req.tgUser.id);
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const session = await client.query("SELECT * FROM withdrawal_ad_sessions WHERE id=$1 AND telegram_id=$2 FOR UPDATE", [sessionId, telegramId]);
    if (!session.rowCount) throw new Error("Invalid ad session.");
    if (session.rows[0].claimed_at) throw new Error("This ad has already been counted.");
    const elapsed = (Date.now() - new Date(session.rows[0].started_at).getTime()) / 1000;
    if (elapsed < 15) throw new Error("Please watch the ad for at least 15 seconds.");
    await client.query("INSERT INTO withdrawal_ad_gates(telegram_id) VALUES($1) ON CONFLICT (telegram_id) DO NOTHING", [telegramId]);
    const gate = await client.query("SELECT * FROM withdrawal_ad_gates WHERE telegram_id=$1 FOR UPDATE", [telegramId]);
    if (gate.rows[0].unlock_until && new Date(gate.rows[0].unlock_until).getTime() > Date.now()) throw new Error("Withdrawal is already unlocked.");
    const nextCount = Number(gate.rows[0].ads_count) + 1;
    const unlocked = nextCount >= 10;
    const unlockUntil = unlocked ? new Date(Date.now() + 30 * 60 * 1000) : null;
    await client.query("UPDATE withdrawal_ad_sessions SET claimed_at=NOW() WHERE id=$1", [sessionId]);
    await client.query("UPDATE withdrawal_ad_gates SET ads_count=$2,unlock_until=$3 WHERE telegram_id=$1", [telegramId, unlocked ? 0 : nextCount, unlockUntil]);
    await client.query("COMMIT");
    res.json({ adsCount: unlocked ? 0 : nextCount, unlockUntil, unlocked });
  } catch (e) {
    await client.query("ROLLBACK");
    res.status(400).json({ error: e.message || "Could not count this ad." });
  } finally { client.release(); }
});

app.post("/api/withdrawals", telegramAuth, async (req, res) => {
  const gateCheck = await pool.query("SELECT unlock_until FROM withdrawal_ad_gates WHERE telegram_id=$1", [String(req.tgUser.id)]);
  if (!gateCheck.rowCount || !gateCheck.rows[0].unlock_until || new Date(gateCheck.rows[0].unlock_until).getTime() <= Date.now()) {
    if (gateCheck.rowCount && gateCheck.rows[0].unlock_until) await pool.query("UPDATE withdrawal_ad_gates SET ads_count=0,unlock_until=NULL WHERE telegram_id=$1", [String(req.tgUser.id)]);
    return res.status(403).json({ error: "Withdrawal locked. Complete 10 ads of at least 15 seconds each to unlock it for 30 minutes." });
  }
  const address = String(req.body.address || "").trim();
  const amount = Math.floor(Number(req.body.amount));
  if (!/^0x[a-fA-F0-9]{40}$/.test(address)) return res.status(400).json({ error: "Enter a valid BEP20 wallet address (0x + 40 characters)." });
  if (!Number.isSafeInteger(amount) || amount < 5000) return res.status(400).json({ error: "Minimum withdrawal is 5,000 BONK." });
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const u = await client.query("SELECT * FROM users WHERE telegram_id=$1 FOR UPDATE", [String(req.tgUser.id)]);
    if (!u.rowCount || Number(u.rows[0].balance) < amount) throw new Error("Insufficient BONK balance.");
    await client.query("UPDATE users SET balance=balance-$2 WHERE telegram_id=$1", [String(req.tgUser.id), amount]);
    await client.query("INSERT INTO withdrawals(telegram_id,user_code,address,amount) VALUES($1,$2,$3,$4)", [String(req.tgUser.id), u.rows[0].user_code, address, amount]);
    await client.query("COMMIT");
    res.json({ ok: true, message: "Withdrawal request submitted. Status: PENDING." });
  } catch (e) {
    await client.query("ROLLBACK");
    res.status(400).json({ error: e.message });
  } finally {
    client.release();
  }
});

app.post("/api/admin/login", async (req, res) => {
  if (!ADMIN_PASSWORD) return res.status(503).json({ error: "ADMIN_PASSWORD is not configured." });
  if (!safeEqual(req.body.password, ADMIN_PASSWORD)) return res.status(401).json({ error: "Incorrect admin password." });
  const token = crypto.randomBytes(32).toString("hex");
  adminSessions.set(token, Date.now());
  res.json({ token });
});
app.get("/api/admin/stats", adminAuth, async (req, res) => {
  const [users, ads, paid, pending, rejected] = await Promise.all([
    pool.query("SELECT COUNT(*)::int AS count FROM users"),
    pool.query("SELECT COALESCE(SUM(total_ads),0)::bigint AS count FROM users"),
    pool.query("SELECT COALESCE(SUM(amount),0)::bigint AS amount FROM withdrawals WHERE status='COMPLETED'"),
    pool.query("SELECT COUNT(*)::int AS count FROM withdrawals WHERE status='PENDING'"),
    pool.query("SELECT COUNT(*)::int AS count FROM withdrawals WHERE status='REJECTED'")
  ]);
  const requests = await pool.query("SELECT id,user_code,telegram_id,address,amount,status,created_at FROM withdrawals ORDER BY id DESC LIMIT 200");
  res.json({ users: users.rows[0].count, ads: Number(ads.rows[0].count), paid: Number(paid.rows[0].amount), pending: pending.rows[0].count, rejected: rejected.rows[0].count, requests: requests.rows });
});
app.post("/api/admin/withdrawals/:id/status", adminAuth, async (req, res) => {
  const id = Number(req.params.id);
  const status = String(req.body.status || "").toUpperCase();
  if (!["PENDING", "COMPLETED", "REJECTED"].includes(status)) return res.status(400).json({ error: "Invalid status." });
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const q = await client.query("SELECT * FROM withdrawals WHERE id=$1 FOR UPDATE", [id]);
    if (!q.rowCount) throw new Error("Withdrawal not found.");
    const w = q.rows[0];
    if (w.status === "REJECTED" && status !== "REJECTED") {
      await client.query("UPDATE users SET balance=balance-$2 WHERE telegram_id=$1", [w.telegram_id, w.amount]);
    }
    if (w.status !== "REJECTED" && status === "REJECTED") {
      await client.query("UPDATE users SET balance=balance+$2 WHERE telegram_id=$1", [w.telegram_id, w.amount]);
    }
    await client.query("UPDATE withdrawals SET status=$2,updated_at=NOW() WHERE id=$1", [id, status]);
    await client.query("COMMIT");
    if (status === "COMPLETED" && w.status !== "COMPLETED") {
      const message = `<b>WITHDRAWAL PAYMENT DETAILS</b>\n\n<b>User ID:</b> ${w.user_code}\n\n<b>Amount:</b> ${Number(w.amount).toLocaleString("en-US")} BONK\n\n<b>Withdrawal Address:</b> <code>${w.address}</code>\n\n<b>Bot:</b> @${BOT_USERNAME}\n\n<b>Payment Status:</b> Successfully Paid\n\nCongratulations! Your withdrawal has been successfully processed. Thank you for using our app!`;
      try { await botSendMessage(PAYMENT_CHANNEL_ID, message); }
      catch (e) { console.error("Payment channel notification failed:", e.message); }
      try { await botSendMessage(w.telegram_id, `Your withdrawal of ${Number(w.amount).toLocaleString("en-US")} BONK has been marked as COMPLETED.`); } catch {}
    }
    if (status === "REJECTED" && w.status !== "REJECTED") {
      try { await botSendMessage(w.telegram_id, `Your withdrawal request #${id} was rejected. ${Number(w.amount).toLocaleString("en-US")} BONK has been refunded to your balance.`); } catch {}
    }
    res.json({ ok: true });
  } catch (e) {
    await client.query("ROLLBACK");
    res.status(400).json({ error: e.message });
  } finally { client.release(); }
});
app.post("/api/admin/tasks", adminAuth, async (req, res) => {
  const title = String(req.body.title || "").trim();
  const url = String(req.body.url || "").trim();
  const reward = Math.floor(Number(req.body.reward || 500));
  if (!title || !/^https:\/\/t\.me\//i.test(url) || !Number.isSafeInteger(reward) || reward < 1) {
    return res.status(400).json({ error: "Enter a task name, valid https://t.me/ link, and positive reward." });
  }
  const q = await pool.query("INSERT INTO tasks(title,url,reward) VALUES($1,$2,$3) RETURNING *", [title, url, reward]);
  res.json({ ok: true, task: q.rows[0] });
});
app.post("/api/admin/tasks/:id/toggle", adminAuth, async (req, res) => {
  const q = await pool.query("UPDATE tasks SET active=NOT active WHERE id=$1 RETURNING active", [Number(req.params.id)]);
  if (!q.rowCount) return res.status(404).json({ error: "Task not found." });
  res.json({ ok: true, active: q.rows[0].active });
});
app.post("/api/admin/reset", adminAuth, async (req, res) => {
  const code = String(req.body.userId || "").trim().toUpperCase();
  const q = await pool.query(
    `UPDATE users SET balance=0,total_ads=0,total_earned=0,referral_count=0,referral_earned=0 WHERE user_code=$1 RETURNING telegram_id,user_code`,
    [code]
  );
  if (!q.rowCount) return res.status(404).json({ error: "User ID not found." });
  res.json({ ok: true, message: `Account ${code} stats and balance reset to zero.` });
});
app.post("/api/admin/broadcast", adminAuth, async (req, res) => {
  const message = String(req.body.message || "").trim();
  if (!message || message.length > 3500) return res.status(400).json({ error: "Enter a message (maximum 3,500 characters)." });
  const users = await pool.query("SELECT telegram_id FROM users");
  let sent = 0, failed = 0;
  for (const u of users.rows) {
    try { await botSendMessage(u.telegram_id, message); sent++; }
    catch { failed++; }
    await new Promise(r => setTimeout(r, 35));
  }
  res.json({ ok: true, sent, failed });
});

app.get("/api/config", (req, res) => res.json({
  botUsername: BOT_USERNAME, supportUsername: SUPPORT_USERNAME,
  webappUrl: WEBAPP_URL, adWaitSeconds: AD_WAIT_SECONDS
}));
app.use("/api", (req, res) => res.status(404).json({ error: "API endpoint not found." }));
app.use((err, req, res, next) => {
  console.error("Request error:", err);
  if (res.headersSent) return next(err);
  res.status(err.status || 500).json({ error: "The server could not process this request. Please try again." });
});

initDb().then(() => {
  app.listen(PORT, () => console.log(`BONK app running on port ${PORT}`));
}).catch(err => {
  console.error("Startup failed:", err);
  process.exit(1);
});
