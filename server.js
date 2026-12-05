require("dotenv").config();

const express = require("express");
const crypto = require("crypto");
const path = require("path");
const store = require("./store");

const app = express();

const PORT = Number(process.env.PORT || 3000);
const SESSION_TTL_HOURS = Number(process.env.SESSION_TTL_HOURS || 720);
const ADMIN_USERNAME = process.env.ADMIN_USERNAME || "magos";
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "";
const ADMIN_DISPLAY_NAME = process.env.ADMIN_DISPLAY_NAME || "МАГОС-АРХИВАРИУС";

// Уровни допуска. 0 — неавторизованный профан, 6 — магос (администратор).
const ACCESS_LEVELS = {
  0: "ПРОФАН",
  1: "ЕПСИЛОН",
  2: "ДЕЛЬТА",
  3: "ГАММА",
  4: "БЕТА",
  5: "АЛЬФА",
  6: "МАГОС-ДОМИНУС"
};
const ADMIN_LEVEL = 6;
const DEFAULT_REGISTER_LEVEL = 1;

app.use(express.json({ limit: "2mb" }));
app.use(express.static(path.join(__dirname, "public")));

// ===== Пароли =====

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, expected] = String(stored || "").split(":");
  if (!salt || !expected) return false;
  const actual = crypto.scryptSync(password, salt, 64).toString("hex");
  try {
    return crypto.timingSafeEqual(Buffer.from(actual, "hex"), Buffer.from(expected, "hex"));
  } catch (_error) {
    return false;
  }
}

// ===== Сессии =====

function getRequestToken(req) {
  const header = String(req.headers.authorization || "");
  if (header.toLowerCase().startsWith("bearer ")) {
    return header.slice(7).trim();
  }
  return String(req.headers["x-session-token"] || "").trim();
}

async function resolveUser(req) {
  const token = getRequestToken(req);
  if (!token) return null;
  const session = await store.getSession(token);
  if (!session) return null;
  const user = await store.getUserById(session.user_id);
  if (!user) return null;
  return { user, token };
}

function publicUser(user) {
  return {
    username: user.username,
    displayName: user.display_name,
    accessLevel: user.access_level,
    accessName: ACCESS_LEVELS[user.access_level] || `УРОВЕНЬ-${user.access_level}`,
    isAdmin: user.access_level >= ADMIN_LEVEL
  };
}

function requireAuth(handler) {
  return async (req, res) => {
    const resolved = await resolveUser(req);
    if (!resolved) {
      res.status(401).json({ error: "++ ДОСТУП ОТКЛОНЁН · ТРЕБУЕТСЯ АУТЕНТИФИКАЦИЯ ++" });
      return;
    }
    req.cogitatorUser = resolved.user;
    req.cogitatorToken = resolved.token;
    await handler(req, res);
  };
}

function requireAdmin(handler) {
  return requireAuth(async (req, res) => {
    if (req.cogitatorUser.access_level < ADMIN_LEVEL) {
      res.status(403).json({ error: "++ ДОСТУП ОТКЛОНЁН · ТРЕБУЕТСЯ САНКЦИЯ МАГОСА ++" });
      return;
    }
    await handler(req, res);
  });
}

function normalizeUsername(value) {
  return String(value || "")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 32);
}

function normalizeArticlePath(value) {
  const raw = String(value || "").trim();
  if (!raw.startsWith("/")) return null;
  const parts = raw.split("/").filter(Boolean);
  if (!parts.length) return null;
  for (const part of parts) {
    if (!/^[a-z0-9а-яё._-]+$/i.test(part)) return null;
  }
  return `/${parts.join("/")}`;
}

// ===== API: аутентификация =====

app.post("/api/auth/register", async (req, res) => {
  try {
    const username = normalizeUsername(req.body?.username);
    const password = String(req.body?.password || "");
    const displayName = String(req.body?.displayName || "").trim().slice(0, 64) || username.toUpperCase();

    if (!username || username.length < 3) {
      res.status(400).json({ error: "ИМЯ УЧЁТНОЙ ЗАПИСИ: МИНИМУМ 3 СИМВОЛА (a-z, 0-9, -, _)." });
      return;
    }
    if (password.length < 4) {
      res.status(400).json({ error: "КОД ДОСТУПА: МИНИМУМ 4 СИМВОЛА." });
      return;
    }

    const existing = await store.getUserByUsername(username);
    if (existing) {
      res.status(409).json({ error: "УЧЁТНАЯ ЗАПИСЬ УЖЕ СУЩЕСТВУЕТ В РЕЕСТРЕ КУЗНИЦЫ." });
      return;
    }

    const user = await store.createUser({
      username,
      passwordHash: hashPassword(password),
      displayName,
      accessLevel: DEFAULT_REGISTER_LEVEL
    });

    const token = crypto.randomBytes(32).toString("hex");
    const expiresAt = new Date(Date.now() + SESSION_TTL_HOURS * 3600 * 1000).toISOString();
    await store.createSession({ token, userId: user.id, expiresAt });

    res.json({ token, user: publicUser(user) });
  } catch (error) {
    res.status(500).json({ error: `СБОЙ КОГИТАТОРА: ${error.message}` });
  }
});

app.post("/api/auth/login", async (req, res) => {
  try {
    const username = normalizeUsername(req.body?.username);
    const password = String(req.body?.password || "");

    const user = await store.getUserByUsername(username);
    if (!user || !verifyPassword(password, user.password_hash)) {
      res.status(401).json({ error: "++ АУТЕНТИФИКАЦИЯ ОТКЛОНЕНА · НЕВЕРНОЕ ИМЯ ИЛИ КОД ++" });
      return;
    }

    const token = crypto.randomBytes(32).toString("hex");
    const expiresAt = new Date(Date.now() + SESSION_TTL_HOURS * 3600 * 1000).toISOString();
    await store.createSession({ token, userId: user.id, expiresAt });

    res.json({ token, user: publicUser(user) });
  } catch (error) {
    res.status(500).json({ error: `СБОЙ КОГИТАТОРА: ${error.message}` });
  }
});

app.post("/api/auth/logout", requireAuth(async (req, res) => {
  await store.deleteSession(req.cogitatorToken);
  res.json({ ok: true });
}));

app.get("/api/me", async (req, res) => {
  const resolved = await resolveUser(req);
  if (!resolved) {
    res.json({ user: null, accessLevels: ACCESS_LEVELS });
    return;
  }
  res.json({ user: publicUser(resolved.user), accessLevels: ACCESS_LEVELS });
});

// ===== API: файловая система =====

app.get("/api/fs", async (req, res) => {
  try {
    const resolved = await resolveUser(req);
    const level = resolved ? resolved.user.access_level : 0;
    const articles = await store.listArticles(level);
    res.json({
      accessLevel: level,
      accessName: ACCESS_LEVELS[level] || `УРОВЕНЬ-${level}`,
      files: articles.map((article) => ({
        path: article.path,
        title: article.title,
        minAccess: article.min_access,
        minAccessName: ACCESS_LEVELS[article.min_access] || `УРОВЕНЬ-${article.min_access}`
      }))
    });
  } catch (error) {
    res.status(500).json({ error: `СБОЙ КОГИТАТОРА: ${error.message}` });
  }
});

app.get("/api/file", async (req, res) => {
  try {
    const requestedPath = normalizeArticlePath(req.query?.path);
    if (!requestedPath) {
      res.status(400).json({ error: "НЕКОРРЕКТНЫЙ ПУТЬ ЗАПИСИ." });
      return;
    }

    const resolved = await resolveUser(req);
    const level = resolved ? resolved.user.access_level : 0;

    const article = await store.getArticle(requestedPath);
    if (!article) {
      res.status(404).json({ error: `ЗАПИСЬ НЕ НАЙДЕНА: ${requestedPath}` });
      return;
    }
    if (article.min_access > level) {
      res.status(403).json({
        error: `++ ДОСТУП ОТКЛОНЁН · ТРЕБУЕТСЯ ДОПУСК ${ACCESS_LEVELS[article.min_access] || article.min_access} И ВЫШЕ ++`
      });
      return;
    }

    res.json({
      path: article.path,
      title: article.title,
      minAccess: article.min_access,
      content: article.content,
      updatedAt: article.updated_at
    });
  } catch (error) {
    res.status(500).json({ error: `СБОЙ КОГИТАТОРА: ${error.message}` });
  }
});

// ===== API: администрирование (МАГОС-ДОМИНУС) =====

app.get("/api/admin/users", requireAdmin(async (_req, res) => {
  const users = await store.listUsers();
  res.json({
    users: users.map((user) => ({
      username: user.username,
      displayName: user.display_name,
      accessLevel: user.access_level,
      accessName: ACCESS_LEVELS[user.access_level] || `УРОВЕНЬ-${user.access_level}`,
      createdAt: user.created_at
    }))
  });
}));

app.put("/api/admin/users/level", requireAdmin(async (req, res) => {
  const username = normalizeUsername(req.body?.username);
  const level = Number(req.body?.level);
  if (!username || !Number.isInteger(level) || level < 1 || level > ADMIN_LEVEL) {
    res.status(400).json({ error: `УКАЖИТЕ username И level (1-${ADMIN_LEVEL}).` });
    return;
  }
  const user = await store.setUserAccessLevel(username, level);
  if (!user) {
    res.status(404).json({ error: `УЧЁТНАЯ ЗАПИСЬ НЕ НАЙДЕНА: ${username}` });
    return;
  }
  res.json({ user: publicUser(user) });
}));

app.delete("/api/admin/users/:username", requireAdmin(async (req, res) => {
  const username = normalizeUsername(req.params.username);
  if (username === req.cogitatorUser.username) {
    res.status(400).json({ error: "НЕЛЬЗЯ УДАЛИТЬ СОБСТВЕННУЮ УЧЁТНУЮ ЗАПИСЬ." });
    return;
  }
  const removed = await store.deleteUser(username);
  if (!removed) {
    res.status(404).json({ error: `УЧЁТНАЯ ЗАПИСЬ НЕ НАЙДЕНА: ${username}` });
    return;
  }
  res.json({ ok: true });
}));

app.get("/api/admin/articles", requireAdmin(async (_req, res) => {
  const articles = await store.listAllArticles();
  res.json({
    files: articles.map((article) => ({
      path: article.path,
      title: article.title,
      minAccess: article.min_access,
      minAccessName: ACCESS_LEVELS[article.min_access] || `УРОВЕНЬ-${article.min_access}`,
      updatedAt: article.updated_at
    }))
  });
}));

app.post("/api/admin/articles", requireAdmin(async (req, res) => {
  const articlePath = normalizeArticlePath(req.body?.path);
  const title = String(req.body?.title || "").trim().slice(0, 200);
  const minAccess = Number(req.body?.minAccess);
  const content = String(req.body?.content || "");

  if (!articlePath) {
    res.status(400).json({ error: "НЕКОРРЕКТНЫЙ ПУТЬ ЗАПИСИ (пример: /archive/personnel/name.rec)." });
    return;
  }
  if (!title) {
    res.status(400).json({ error: "УКАЖИТЕ title." });
    return;
  }
  if (!Number.isInteger(minAccess) || minAccess < 1 || minAccess > ADMIN_LEVEL) {
    res.status(400).json({ error: `minAccess ДОЛЖЕН БЫТЬ 1-${ADMIN_LEVEL}.` });
    return;
  }

  const article = await store.upsertArticle({ path: articlePath, title, minAccess, content });
  res.json({
    file: {
      path: article.path,
      title: article.title,
      minAccess: article.min_access
    }
  });
}));

app.delete("/api/admin/articles", requireAdmin(async (req, res) => {
  const articlePath = normalizeArticlePath(req.query?.path);
  if (!articlePath) {
    res.status(400).json({ error: "НЕКОРРЕКТНЫЙ ПУТЬ ЗАПИСИ." });
    return;
  }
  const removed = await store.deleteArticle(articlePath);
  if (!removed) {
    res.status(404).json({ error: `ЗАПИСЬ НЕ НАЙДЕНА: ${articlePath}` });
    return;
  }
  res.json({ ok: true });
}));

app.get("/api/health", (_req, res) => {
  res.json({
    ok: true,
    postgres: store.isPostgresEnabled,
    levels: ACCESS_LEVELS
  });
});

app.get("*", (_req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html"));
});

// ===== Запуск =====

async function bootstrap() {
  const { postgres } = await store.init();
  console.log(postgres
    ? "[cogitator] PostgreSQL: подключен, схема готова."
    : "[cogitator] PostgreSQL: DATABASE_URL не задан — используется in-memory хранилище (данные НЕ сохраняются).");

  const userCount = await store.countUsers();
  if (userCount === 0) {
    if (ADMIN_PASSWORD) {
      await store.createUser({
        username: normalizeUsername(ADMIN_USERNAME),
        passwordHash: hashPassword(ADMIN_PASSWORD),
        displayName: ADMIN_DISPLAY_NAME,
        accessLevel: ADMIN_LEVEL
      });
      console.log(`[cogitator] Создана учётная запись администратора: ${ADMIN_USERNAME} (МАГОС-ДОМИНУС).`);
    } else {
      console.warn("[cogitator] ADMIN_PASSWORD не задан — административная учётная запись НЕ создана.");
    }
  }

  app.listen(PORT, () => {
    console.log(`[cogitator] Ноосферный терминал слушает порт ${PORT}.`);
  });
}

bootstrap().catch((error) => {
  console.error("[cogitator] Критический сбой запуска:", error);
  process.exit(1);
});
