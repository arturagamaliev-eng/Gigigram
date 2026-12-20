
const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
const { Pool } = require("pg");
const { TelegramClient, Api } = require("telegram");
const { StringSession } = require("telegram/sessions");
const { computeCheck } = require("telegram/Password");

const app = express();

const PORT = process.env.PORT || 3000;
const API_ID = Number(process.env.API_ID);
const API_HASH = process.env.API_HASH;
const ACCESS_KEY = process.env.APP_ACCESS_KEY;
const FRONTEND = "https://gigigram-2.onrender.com";

if (!API_ID || !API_HASH || !ACCESS_KEY || ACCESS_KEY.length < 32) {
  throw new Error("Missing configuration or weak APP_ACCESS_KEY");
}

if (!process.env.DATABASE_URL) {
  throw new Error("DATABASE_URL is missing");
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.PGSSL === "true"
    ? { rejectUnauthorized: false }
    : undefined
});

const encryptionKey = crypto
  .createHash("sha256")
  .update("gigigram-session-v1:" + ACCESS_KEY)
  .digest();

app.use(cors({
  origin: FRONTEND,
  credentials: true
}));

app.use(express.json({ limit: "20kb" }));

const COOKIE = "gigigram_auth";
const SESSION_HOURS = 12;

let client = null;
let pendingPhone = null;
let pendingCodeHash = null;
let telegramConnected = false;

const loginAttempts = new Map();

function encryptSession(value) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", encryptionKey, iv);

  const encrypted = Buffer.concat([
    cipher.update(value, "utf8"),
    cipher.final()
  ]);

  return {
    data: encrypted.toString("base64"),
    iv: iv.toString("base64"),
    tag: cipher.getAuthTag().toString("base64")
  };
}

function decryptSession(record) {
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    encryptionKey,
    Buffer.from(record.iv, "base64")
  );

  decipher.setAuthTag(Buffer.from(record.tag, "base64"));

  return Buffer.concat([
    decipher.update(Buffer.from(record.data, "base64")),
    decipher.final()
  ]).toString("utf8");
}

function makeToken() {
  const payload = Buffer.from(JSON.stringify({
    exp: Date.now() + SESSION_HOURS * 60 * 60 * 1000
  })).toString("base64url");

  const signature = crypto
    .createHmac("sha256", ACCESS_KEY)
    .update(payload)
    .digest("base64url");

  return payload + "." + signature;
}

function validToken(token) {
  if (!token || typeof token !== "string") return false;

  const parts = token.split(".");
  if (parts.length !== 2) return false;

  const expected = crypto
    .createHmac("sha256", ACCESS_KEY)
    .update(parts[0])
    .digest();

  let actual;

  try {
    actual = Buffer.from(parts[1], "base64url");
  } catch {
    return false;
  }

  if (
    actual.length !== expected.length ||
    !crypto.timingSafeEqual(actual, expected)
  ) {
    return false;
  }

  try {
    const payload = JSON.parse(
      Buffer.from(parts[0], "base64url").toString()
    );

    return Number(payload.exp) > Date.now();
  } catch {
    return false;
  }
}

function readCookie(req, name) {
  const cookies = (req.headers.cookie || "").split(";");

  for (const item of cookies) {
    const index = item.indexOf("=");
    if (index < 0) continue;

    const key = item.slice(0, index).trim();

    if (key === name) {
      return decodeURIComponent(item.slice(index + 1).trim());
    }
  }

  return null;
}

function requireAccess(req, res, next) {
  const token = readCookie(req, COOKIE);

  if (!validToken(token)) {
    return res.status(401).json({ error: "Access denied" });
  }

  next();
}

function checkOrigin(req, res, next) {
  const origin = req.headers.origin;

  if (origin && origin !== FRONTEND) {
    return res.status(403).json({ error: "Invalid origin" });
  }

  next();
}

app.use("/api", checkOrigin);

// Статус
app.get("/api/status", (req, res) => {
  res.json({
    online: true,
    name: "GigiGram Server",
    authenticated: validToken(readCookie(req, COOKIE)),
    telegramConnected
  });
});

// Вхід
app.post("/api/access/login", (req, res) => {
  const ip = req.ip;
  const now = Date.now();

  let attempt = loginAttempts.get(ip);

  if (!attempt || now > attempt.until) {
    attempt = { count: 0, until: now + 15 * 60 * 1000 };
  }

  if (attempt.count >= 5) {
    return res.status(429).json({ error: "Too many attempts. Try later." });
  }

  const supplied = Buffer.from(String(req.body.key || ""));
  const expected = Buffer.from(ACCESS_KEY);

  const matches = supplied.length === expected.length &&
    crypto.timingSafeEqual(supplied, expected);

  if (!matches) {
    attempt.count++;
    loginAttempts.set(ip, attempt);
    return res.status(401).json({ error: "Incorrect key" });
  }

  loginAttempts.delete(ip);

  res.cookie(COOKIE, makeToken(), {
    httpOnly: true,
    secure: true,
    sameSite: "none",
    path: "/",
    maxAge: SESSION_HOURS * 60 * 60 * 1000
  });

  res.json({ success: true });
});

// Вихід
app.post("/api/access/logout", (req, res) => {
  res.clearCookie(COOKIE, {
    httpOnly: true,
    secure: true,
    sameSite: "none",
    path: "/"
  });

  res.json({ success: true });
});

// Перевірка доступу
app.get("/api/access/check", requireAccess, (req, res) => {
  res.json({ authorized: true });
});

// Запит коду Telegram
app.post("/api/auth/send-code", requireAccess, async (req, res) => {
  try {
    const phone = String(req.body.phone || "").trim();

    if (!/^\+[1-9]\d{7,14}$/.test(phone)) {
      return res.status(400).json({ error: "Invalid phone number" });
    }

    if (client) {
      await client.disconnect().catch(() => {});
    }

    client = new TelegramClient(
      new StringSession(""),
      API_ID,
      API_HASH,
      { connectionRetries: 5 }
    );

    await client.connect();

    const result = await client.sendCode(
      { apiId: API_ID, apiHash: API_HASH },
      phone
    );

    pendingPhone = phone;
    pendingCodeHash = result.phoneCodeHash;

    res.json({ success: true });
  } catch (error) {
    console.error("Send code error:", error.message);
    res.status(400).json({ error: "Could not request Telegram code" });
  }
});

// Підтвердження коду
app.post("/api/auth/verify-code", requireAccess, async (req, res) => {
  try {
    if (!client || !pendingPhone || !pendingCodeHash) {
      return res.status(400).json({ error: "Request a code first" });
    }

    const code = String(req.body.code || "").trim();

    if (!/^\d{4,8}$/.test(code)) {
      return res.status(400).json({ error: "Invalid code" });
    }

    await client.invoke(new Api.auth.SignIn({
      phoneNumber: pendingPhone,
      phoneCodeHash: pendingCodeHash,
      phoneCode: code
    }));

    await saveTelegramSession();

    res.json({ success: true, telegramConnected: true });
  } catch (error) {
    const errorCode = error.errorMessage || error.message || "";

    if (errorCode.includes("SESSION_PASSWORD_NEEDED")) {
      return res.json({ success: false, needsPassword: true });
    }

    console.error("Telegram login error:", errorCode);
    res.status(400).json({ error: "Telegram sign-in failed" });
  }
});

// Двоетапний пароль
app.post("/api/auth/verify-password", requireAccess, async (req, res) => {
  try {
    if (!client) {
      return res.status(400).json({ error: "No pending login" });
    }

    const passwordText = String(req.body.password || "");

    if (!passwordText || passwordText.length > 256) {
      return res.status(400).json({ error: "Invalid password" });
    }

    const passwordInfo = await client.invoke(
      new Api.account.GetPassword()
    );

    const passwordCheck = await computeCheck(
      passwordInfo,
      passwordText
    );

    await client.invoke(new Api.auth.CheckPassword({
      password: passwordCheck
    }));

    await saveTelegramSession();

    res.json({ success: true, telegramConnected: true });
  } catch (error) {
    console.error("Telegram password error:", error.errorMessage || error.message);
    res.status(400).json({ error: "Telegram password verification failed" });
  }
});

// Список чатів
app.get("/api/telegram/dialogs", requireAccess, async (req, res) => {
  try {
    if (!client || !telegramConnected) {
      return res.status(400).json({ error: "Telegram is not connected" });
    }

    const dialogs = await client.getDialogs({ limit: 100 });

    const chats = dialogs.map(dialog => {
      const entity = dialog.entity;
      const message = dialog.message;

      let type = "chat";

      if (entity instanceof Api.User) {
        type = "private";
      } else if (entity instanceof Api.Chat) {
        type = "group";
      } else if (entity instanceof Api.Channel) {
        type = entity.broadcast ? "channel" : "group";
      }

      return {
        id: String(dialog.id),
        title: dialog.title || "Без назви",
        type,
        unreadCount: Number(dialog.unreadCount || 0),
        lastMessage: message
          ? (message.message || (message.media ? "Медіафайл" : ""))
          : "",
        lastDate: message && message.date ? message.date : null
      };
    });

    res.json({ success: true, chats });
  } catch (error) {
    console.error("Dialogs error:", error.message);
    res.status(500).json({ error: "Could not load chats" });
  }
});

// Повідомлення вибраного чату
app.get("/api/telegram/messages/:id", requireAccess, async (req, res) => {
  try {
    if (!client || !telegramConnected) {
      return res.status(400).json({ error: "Telegram is not connected" });
    }

    const chatId = String(req.params.id);

    if (!/^-?\d+$/.test(chatId)) {
      return res.status(400).json({ error: "Invalid chat ID" });
    }

    const dialogs = await client.getDialogs({ limit: 100 });
    const dialog = dialogs.find(item => String(item.id) === chatId);

    if (!dialog || !dialog.entity) {
      return res.status(404).json({ error: "Chat not found" });
    }

    const messages = await client.getMessages(dialog.entity, {
      limit: 50
    });

    res.json({
      success: true,
      chat: {
        id: chatId,
        title: dialog.title || "Без назви"
      },
      messages: messages.map(message => ({
        id: String(message.id),
        text: message.message || "",
        date: message.date || null,
        outgoing: Boolean(message.out),
        senderId: message.senderId ? String(message.senderId) : null,
        hasMedia: Boolean(message.media)
      })).reverse()
    });
  } catch (error) {
    console.error("Messages error:", error.message);
    res.status(500).json({ error: "Could not load messages" });
  }
});

// Збереження сесії
async function saveTelegramSession() {
  const session = client.session.save();
  const encrypted = encryptSession(session);

  await pool.query(
    `INSERT INTO gigigram_private_state
      (id, session_data, session_iv, session_tag)
     VALUES (1, $1, $2, $3)
     ON CONFLICT (id) DO UPDATE SET
       session_data = EXCLUDED.session_data,
       session_iv = EXCLUDED.session_iv,
       session_tag = EXCLUDED.session_tag`,
    [encrypted.data, encrypted.iv, encrypted.tag]
  );

  pendingPhone = null;
  pendingCodeHash = null;
  telegramConnected = true;
}

// Відновлення сесії
async function restoreTelegramSession() {
  const result = await pool.query(
    "SELECT session_data, session_iv, session_tag FROM gigigram_private_state WHERE id = 1"
  );

  if (!result.rows.length) return;

  const row = result.rows[0];

  const session = decryptSession({
    data: row.session_data,
    iv: row.session_iv,
    tag: row.session_tag
  });

  client = new TelegramClient(
    new StringSession(session),
    API_ID,
    API_HASH,
    { connectionRetries: 5 }
  );

  await client.connect();
  await client.getMe();

  telegramConnected = true;
}

// Запуск
async function start() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS gigigram_private_state (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      session_data TEXT NOT NULL,
      session_iv TEXT NOT NULL,
      session_tag TEXT NOT NULL
    )
  `);

  try {
    await restoreTelegramSession();
    console.log("Telegram session restored");
  } catch (error) {
    telegramConnected = false;
    client = null;
    console.error("Telegram session restore failed:", error.message);
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log("GigiGram Server started on port " + PORT);
  });
}

start().catch(error => {
  console.error("Server startup failed:", error.message);
  process.exit(1);
});
