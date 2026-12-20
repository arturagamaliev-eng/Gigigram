
const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
const { TelegramClient } = require("telegram");
const { StringSession } = require("telegram/sessions");

const app = express();

app.use(cors({
  origin: "https://gigigram-2.onrender.com"
}));
app.use(express.json({ limit: "20kb" }));

const API_ID = Number(process.env.API_ID);
const API_HASH = process.env.API_HASH;
const ACCESS_KEY = process.env.APP_ACCESS_KEY;

let client = null;
let pendingPhone = null;
let pendingCodeHash = null;
let telegramConnected = false;

function authorized(req, res, next) {
  const supplied = req.headers.authorization || "";
  const expected = "Bearer " + (ACCESS_KEY || "");

  const a = Buffer.from(supplied);
  const b = Buffer.from(expected);

  if (!ACCESS_KEY || a.length !== b.length ||
      !crypto.timingSafeEqual(a, b)) {
    return res.status(401).json({ error: "Unauthorized" });
  }

  next();
}

app.get("/api/status", (req, res) => {
  res.json({
    online: true,
    name: "GigiGram Server",
    telegramConnected: false
  });
});

app.post("/api/auth/send-code", authorized, async (req, res) => {
  try {
    if (!API_ID || !API_HASH) {
      return res.status(500).json({ error: "Telegram API not configured" });
    }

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

    res.json({ success: true, message: "Code requested" });
  } catch (error) {
    console.error("Telegram send-code error:", error.message);
    res.status(400).json({ error: "Could not request Telegram code" });
  }
});

app.post("/api/auth/verify-code", authorized, async (req, res) => {
  try {
    if (!client || !pendingPhone || !pendingCodeHash) {
      return res.status(400).json({ error: "Request a code first" });
    }

    const code = String(req.body.code || "").trim();

    if (!/^\d{4,8}$/.test(code)) {
      return res.status(400).json({ error: "Invalid code format" });
    }

    await client.signIn({
      phoneNumber: pendingPhone,
      phoneCodeHash: pendingCodeHash,
      phoneCode: code
    });

    telegramConnected = true;
    pendingPhone = null;
    pendingCodeHash = null;

    res.json({ success: true, telegramConnected: true });
  } catch (error) {
    if (error.message === "SESSION_PASSWORD_NEEDED") {
      return res.json({ success: false, needsPassword: true });
    }

    console.error("Telegram sign-in error:", error.message);
    res.status(400).json({ error: "Telegram sign-in failed" });
  }
});

app.post("/api/auth/verify-password", authorized, async (req, res) => {
  try {
    if (!client) {
      return res.status(400).json({ error: "No pending login" });
    }

    const password = String(req.body.password || "");

    if (!password || password.length > 256) {
      return res.status(400).json({ error: "Invalid password" });
    }

    await client.checkPassword(password);

    telegramConnected = true;
    pendingPhone = null;
    pendingCodeHash = null;

    res.json({ success: true, telegramConnected: true });
  } catch (error) {
    console.error("Telegram password error:", error.message);
    res.status(400).json({ error: "Telegram password verification failed" });
  }
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, "0.0.0.0", () => {
  console.log("GigiGram Server started on port " + PORT);
});
