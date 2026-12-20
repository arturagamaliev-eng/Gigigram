
const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
const { Pool } = require("pg");
const { TelegramClient, Api, events, utils } = require("telegram");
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
let handlersAttached = false;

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

  const actual = Buffer.from(parts[1], "base64url");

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
  if (!validToken(readCookie(req, COOKIE))) {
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

// Архівування повідомлення
async function archiveMessage(chatId, message) {
  if (!chatId || !message || !message.id) return;

  await pool.query(
    `INSERT INTO gigigram_message_archive
      (chat_id, message_id, message_text, message_date, outgoing, deleted)
     VALUES ($1, $2, $3, $4, $5, FALSE)
     ON CONFLICT (chat_id, message_id)
     DO UPDATE SET
       message_text = EXCLUDED.message_text,
       message_date = EXCLUDED.message_date,
       outgoing = EXCLUDED.outgoing`,
    [
      String(chatId),
      String(message.id),
      message.message || "",
      message.date || null,
      Boolean(message.out)
    ]
  );
}

// Слухач нових повідомлень і подій видалення
function attachTelegramHandlers() {
  if (!client || handlersAttached) return;

  handlersAttached = true;

  client.addEventHandler(async update => {
    try {
      const name = update.className;

      // Нове повідомлення
      if (
        name === "UpdateNewMessage" ||
        name === "UpdateNewChannelMessage"
      ) {
        const message = update.message;

        if (message && message.peerId) {
          const chatId = utils.getPeerId(message.peerId);

          await archiveMessage(chatId, message);
        }
      }

      // Видалення повідомлень у каналах і супергрупах
      if (name === "UpdateDeleteChannelMessages") {
        const peer = new Api.PeerChannel({
          channelId: update.channelId
        });

        const chatId = utils.getPeerId(peer);

        for (const id of update.messages || []) {
          await pool.query(
            `UPDATE gigigram_message_archive
             SET deleted = TRUE
             WHERE chat_id = $1 AND message_id = $2`,
            [String(chatId), String(id)]
          );
        }
      }
    } catch (error) {
      console.error("Telegram update error:", error.message);
    }
  }, new events.Raw({}));
}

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

    handlersAttached = false;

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

// Повідомлення чату та архів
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

    const liveMessages = await client.getMessages(dialog.entity, {
      limit: 50
    });

    for (const message of liveMessages) {
      await archiveMessage(chatId, message);
    }

    const archived = await pool.query(
      `SELECT message_id, message_text, message_date,
              outgoing, deleted
       FROM gigigram_message_archive
       WHERE chat_id = $1
       ORDER BY message_date ASC NULLS LAST
       LIMIT 200`,
      [chatId]
    );

    const messageMap = new Map();

    for (const row of archived.rows) {
      messageMap.set(String(row.message_id), {
        id: String(row.message_id),
        text: row.message_text,
        date: row.message_date ? Number(row.message_date) : null,
        outgoing: row.outgoing,
        deleted: row.deleted,
        hasMedia: false
      });
    }

    for (const message of liveMessages) {
      messageMap.set(String(message.id), {
        id: String(message.id),
        text: message.message || "",
        date: message.date || null,
        outgoing: Boolean(message.out),
        deleted: false,
        hasMedia: Boolean(message.media)
      });
    }

    const messages = Array.from(messageMap.values())
      .sort((a, b) => (a.date || 0) - (b.date || 0));

    res.json({
      success: true,
      chat: {
        id: chatId,
        title: dialog.title || "Без назви"
      },
      messages
    });
  } catch (error) {
    console.error("Messages error:", error.message);
    res.status(500).json({ error: "Could not load messages" });
  }
});

// Надсилання повідомлення
app.post("/api/telegram/send", requireAccess, async (req, res) => {
  try {
    if (!client || !telegramConnected) {
      return res.status(400).json({ error: "Telegram is not connected" });
    }

    const chatId = String(req.body.chatId || "");
    const text = String(req.body.text || "").trim();

    if (!/^-?\d+$/.test(chatId)) {
      return res.status(400).json({ error: "Invalid chat ID" });
    }

    if (!text || text.length > 4096) {
      return res.status(400).json({
        error: "Message must contain 1–4096 characters"
      });
    }

    const dialogs = await client.getDialogs({ limit: 100 });
    const dialog = dialogs.find(item => String(item.id) === chatId);

    if (!dialog || !dialog.entity) {
      return res.status(404).json({ error: "Chat not found" });
    }

    const sent = await client.sendMessage(dialog.entity, {
      message: text
    });

    await archiveMessage(chatId, sent);

    res.json({
      success: true,
      message: {
        id: String(sent.id),
        text: sent.message || text,
        date: sent.date || Math.floor(Date.now() / 1000),
        outgoing: true,
        deleted: false,
        hasMedia: Boolean(sent.media)
      }
    });
  } catch (error) {
    console.error("Send message error:", error.message);
    res.status(500).json({ error: "Could not send message" });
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

  attachTelegramHandlers();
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
  attachTelegramHandlers();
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

  await pool.query(`
    CREATE TABLE IF NOT EXISTS gigigram_message_archive (
      chat_id TEXT NOT NULL,
      message_id TEXT NOT NULL,
      message_text TEXT NOT NULL DEFAULT '',
      message_date BIGINT,
      outgoing BOOLEAN NOT NULL DEFAULT FALSE,
      deleted BOOLEAN NOT NULL DEFAULT FALSE,
      PRIMARY KEY (chat_id, message_id)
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
