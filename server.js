
const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
const { Pool } = require("pg");
const { TelegramClient, Api } = require("telegram");
const { StringSession } = require("telegram/sessions");
const { computeCheck } = require("telegram/Password");

const app = express();

const PORT = process.env.PORT || 10000;
const API_ID = Number(process.env.API_ID);
const API_HASH = process.env.API_HASH || "";
const ACCESS_KEY = process.env.APP_ACCESS_KEY || "";
const DATABASE_URL = process.env.DATABASE_URL || "";
const FRONTEND_URL = "https://gigigram-2.onrender.com";

if (
  !API_ID ||
  !API_HASH ||
  ACCESS_KEY.length < 32 ||
  !DATABASE_URL
) {
  throw new Error("Missing configuration or weak APP_ACCESS_KEY");
}

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

app.use(cors({
  origin: FRONTEND_URL,
  credentials: true
}));

app.use(express.json({ limit: "20kb" }));

let client = null;
let telegramConnected = false;
let pendingPhone = "";
let pendingPhoneCodeHash = "";

function makeToken() {
  const payload = Buffer.from(JSON.stringify({
    exp: Date.now() + 12 * 60 * 60 * 1000
  })).toString("base64url");

  const signature = crypto
    .createHmac("sha256", ACCESS_KEY)
    .update(payload)
    .digest("base64url");

  return payload + "." + signature;
}

function checkToken(token) {
  try {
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
    ) return false;

    const data = JSON.parse(
      Buffer.from(parts[0], "base64url").toString()
    );

    return data.exp > Date.now();
  } catch {
    return false;
  }
}

function requireAccess(req, res, next) {
  const cookies = (req.headers.cookie || "").split(";");

  const item = cookies.find(x =>
    x.trim().startsWith("gigigram_auth=")
  );

  const token = item
    ? item.trim().substring("gigigram_auth=".length)
    : "";

  if (!checkToken(token)) {
    return res.status(401).json({ error: "Access denied" });
  }

  next();
}

function requireTelegram(req, res, next) {
  if (!client || !telegramConnected) {
    return res.status(503).json({
      error: "Telegram is not connected"
    });
  }

  next();
}

function encryptionKey() {
  return crypto
    .createHash("sha256")
    .update("gigigram-session-v1:" + ACCESS_KEY)
    .digest();
}

function encryptSession(value) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(
    "aes-256-gcm",
    encryptionKey(),
    iv
  );

  const encrypted = Buffer.concat([
    cipher.update(value, "utf8"),
    cipher.final()
  ]);

  return [
    iv.toString("base64"),
    cipher.getAuthTag().toString("base64"),
    encrypted.toString("base64")
  ].join(":");
}

function decryptSession(value) {
  const [ivText, tagText, encryptedText] = value.split(":");

  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    encryptionKey(),
    Buffer.from(ivText, "base64")
  );

  decipher.setAuthTag(Buffer.from(tagText, "base64"));

  return Buffer.concat([
    decipher.update(Buffer.from(encryptedText, "base64")),
    decipher.final()
  ]).toString("utf8");
}

async function saveTelegramSession() {
  if (!client) throw new Error("Telegram client missing");

  const session = client.session.save();
  const encrypted = encryptSession(session);

  await pool.query(
    `INSERT INTO gigigram_private_state (id, session_data)
     VALUES (1, $1)
     ON CONFLICT (id)
     DO UPDATE SET session_data = EXCLUDED.session_data`,
    [encrypted]
  );

  telegramConnected = true;
}

async function createTelegramClient(session = "") {
  const telegram = new TelegramClient(
    new StringSession(session),
    API_ID,
    API_HASH,
    { connectionRetries: 5 }
  );

  await telegram.connect();

  if (!(await telegram.isUserAuthorized())) {
    await telegram.disconnect();
    throw new Error("Telegram authorization required");
  }

  await telegram.getMe();

  return telegram;
}

function formatMessage(message) {
  return {
    id: String(message.id),
    text: message.message || message.text || "",
    outgoing: Boolean(message.out),
    date: message.date
      ? new Date(message.date * 1000).toISOString()
      : null,
    hasMedia: Boolean(message.media),
    deleted: false
  };
}

async function archiveMessage(chatId, message) {
  if (!message || !message.id) return;

  await pool.query(
    `INSERT INTO gigigram_message_archive
     (chat_id, message_id, message_text, outgoing, message_date)
     VALUES ($1, $2, $3, $4, $5)
     ON CONFLICT (chat_id, message_id) DO NOTHING`,
    [
      String(chatId),
      String(message.id),
      message.message || message.text || "",
      Boolean(message.out),
      message.date
        ? new Date(message.date * 1000)
        : new Date()
    ]
  );
}

app.post("/api/access/login", async (req, res) => {
  const key = String(req.body.key || "");

  const a = Buffer.from(key);
  const b = Buffer.from(ACCESS_KEY);

  if (
    a.length !== b.length ||
    !crypto.timingSafeEqual(a, b)
  ) {
    return res.status(401).json({ error: "Wrong access key" });
  }

  res.cookie("gigigram_auth", makeToken(), {
    httpOnly: true,
    secure: true,
    sameSite: "none",
    maxAge: 12 * 60 * 60 * 1000,
    path: "/"
  });

  res.json({ success: true });
});

app.get("/api/access/check", requireAccess, (req, res) => {
  res.json({ authenticated: true });
});

app.post("/api/access/logout", (req, res) => {
  res.clearCookie("gigigram_auth", {
    httpOnly: true,
    secure: true,
    sameSite: "none",
    path: "/"
  });

  res.json({ success: true });
});

app.post("/api/auth/send-code", requireAccess, async (req, res) => {
  try {
    const phone = String(req.body.phone || "").trim();

    if (!phone) {
      return res.status(400).json({ error: "Enter phone number" });
    }

    if (client) {
      try { await client.disconnect(); } catch {}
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
    pendingPhoneCodeHash = result.phoneCodeHash;

    res.json({ success: true });
  } catch (error) {
    console.error("Send code error:", error.message);
    res.status(400).json({ error: error.message });
  }
});

app.post("/api/auth/verify-code", requireAccess, async (req, res) => {
  try {
    const code = String(req.body.code || "").trim();

    if (!client || !pendingPhoneCodeHash) {
      return res.status(400).json({ error: "Request a new code first" });
    }

    try {
      await client.invoke(new Api.auth.SignIn({
        phoneNumber: pendingPhone,
        phoneCodeHash: pendingPhoneCodeHash,
        phoneCode: code
      }));
    } catch (error) {
      if (
        error.errorMessage === "SESSION_PASSWORD_NEEDED" ||
        error.message.includes("SESSION_PASSWORD_NEEDED")
      ) {
        return res.json({ success: true, needsPassword: true });
      }

      throw error;
    }

    await saveTelegramSession();

    pendingPhone = "";
    pendingPhoneCodeHash = "";

    res.json({ success: true });
  } catch (error) {
    console.error("Telegram code error:", error.message);
    res.status(400).json({ error: error.message });
  }
});

app.post("/api/auth/verify-password", requireAccess, async (req, res) => {
  try {
    const password = String(req.body.password || "");

    if (!client || !password) {
      return res.status(400).json({ error: "Enter password" });
    }

    const passwordInfo = await client.invoke(
      new Api.account.GetPassword({})
    );

    const passwordCheck = await computeCheck(
      passwordInfo,
      password
    );

    await client.invoke(
      new Api.auth.CheckPassword({
        password: passwordCheck
      })
    );

    await saveTelegramSession();

    pendingPhone = "";
    pendingPhoneCodeHash = "";

    res.json({ success: true });
  } catch (error) {
    console.error("Telegram password error:", error.message);
    res.status(400).json({ error: error.message });
  }
});

app.get(
  "/api/telegram/status",
  requireAccess,
  (req, res) => {
    res.json({ connected: telegramConnected });
  }
);

app.get(
  "/api/telegram/dialogs",
  requireAccess,
  requireTelegram,
  async (req, res) => {
    try {
      const dialogs = await client.getDialogs({ limit: 100 });

      const result = dialogs.map(dialog => {
        const last = dialog.message;

        return {
          id: String(dialog.id),
          title: dialog.title || dialog.name || "Unknown",
          name: dialog.title || dialog.name || "Unknown",
          lastMessage: last
            ? (last.message || last.text || "")
            : "",
          message: last
            ? (last.message || last.text || "")
            : "",
          date: last && last.date
            ? new Date(last.date * 1000).toISOString()
            : null,
          unreadCount: dialog.unreadCount || 0,
          isGroup: Boolean(dialog.isGroup),
          isChannel: Boolean(dialog.isChannel)
        };
      });

      res.json(result);
    } catch (error) {
      console.error("Dialogs error:", error.message);
      res.status(500).json({ error: error.message });
    }
  }
);

app.get(
  "/api/telegram/messages/:id",
  requireAccess,
  requireTelegram,
  async (req, res) => {
    try {
      const chatId = String(req.params.id);

      const dialogs = await client.getDialogs({ limit: 100 });

      const dialog = dialogs.find(
        item => String(item.id) === chatId
      );

      if (!dialog || !dialog.entity) {
        return res.status(404).json({ error: "Chat not found" });
      }

      const liveMessages = await client.getMessages(
        dialog.entity,
        { limit: 50 }
      );

      for (const message of liveMessages) {
        await archiveMessage(chatId, message);
      }

      const archived = await pool.query(
        `SELECT message_id, message_text, outgoing, message_date
         FROM gigigram_message_archive
         WHERE chat_id = $1
         ORDER BY message_date DESC
         LIMIT 200`,
        [chatId]
      );

      const messages = new Map();

      for (const row of archived.rows) {
        messages.set(String(row.message_id), {
          id: String(row.message_id),
          text: row.message_text || "",
          outgoing: row.outgoing,
          date: row.message_date,
          hasMedia: false,
          deleted: false
        });
      }

      for (const message of liveMessages) {
        messages.set(String(message.id), formatMessage(message));
      }

      const result = Array.from(messages.values())
        .sort((a, b) =>
          new Date(a.date || 0) - new Date(b.date || 0)
        );

      res.json(result);
    } catch (error) {
      console.error("Messages error:", error.message);
      res.status(500).json({ error: error.message });
    }
  }
);

app.post(
  "/api/telegram/send",
  requireAccess,
  requireTelegram,
  async (req, res) => {
    try {
      const chatId = String(req.body.chatId || "");
      const text = String(req.body.text || "").trim();

      if (!chatId || !text) {
        return res.status(400).json({
          error: "Chat and message are required"
        });
      }

      if (text.length > 4000) {
        return res.status(400).json({
          error: "Message is too long"
        });
      }

      const dialogs = await client.getDialogs({ limit: 100 });

      const dialog = dialogs.find(
        item => String(item.id) === chatId
      );

      if (!dialog || !dialog.entity) {
        return res.status(404).json({ error: "Chat not found" });
      }

      const sent = await client.sendMessage(
        dialog.entity,
        { message: text }
      );

      await archiveMessage(chatId, sent);

      res.json({
        success: true,
        message: formatMessage(sent)
      });
    } catch (error) {
      console.error("Send message error:", error.message);
      res.status(500).json({ error: error.message });
    }
  }
);

async function restoreTelegramSession() {
  const result = await pool.query(
    "SELECT session_data FROM gigigram_private_state WHERE id = 1"
  );

  if (!result.rows.length) {
    console.log("No saved Telegram session");
    return;
  }

  const saved = decryptSession(result.rows[0].session_data);

  client = await createTelegramClient(saved);
  telegramConnected = true;

  console.log("Telegram session restored");
}

async function startServer() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS gigigram_private_state (
      id INTEGER PRIMARY KEY,
      session_data TEXT NOT NULL
    )
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS gigigram_message_archive (
      chat_id TEXT NOT NULL,
      message_id TEXT NOT NULL,
      message_text TEXT,
      outgoing BOOLEAN DEFAULT FALSE,
      message_date TIMESTAMPTZ DEFAULT NOW(),
      PRIMARY KEY (chat_id, message_id)
    )
  `);

  try {
    await restoreTelegramSession();
  } catch (error) {
    telegramConnected = false;
    client = null;
    console.error("Telegram session restore failed:", error.message);
  }

  app.listen(PORT, "0.0.0.0", () => {
    console.log("GigiGram Server started on port " + PORT);
  });
}

startServer().catch(error => {
  console.error("Server startup failed:", error);
  process.exit(1);
});
