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

// ===== Внешние документы (Google Docs / Apps Script) — по образцу death-korps-of-krieg =====

const EXTERNAL_DOC_CACHE_TTL_MS = 60_000;
const externalDocCache = new Map(); // url -> { data, expiresAt }

const ALLOWED_DOC_TAGS = new Set([
  "p", "br", "hr", "strong", "em", "u", "b", "i", "s", "sup", "sub",
  "h1", "h2", "h3", "h4", "h5", "h6", "blockquote", "ul", "ol", "li",
  "table", "thead", "tbody", "tr", "td", "th", "a", "img"
]);

function escapeHtml(value) {
  return String(value || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function decodeEntities(value) {
  return String(value || "")
    .replace(/&nbsp;/gi, " ")
    .replace(/&#(\d+);/g, (_m, code) => {
      try { return String.fromCodePoint(Number(code)); } catch (_e) { return ""; }
    })
    .replace(/&#x([0-9a-f]+);/gi, (_m, code) => {
      try { return String.fromCodePoint(parseInt(code, 16)); } catch (_e) { return ""; }
    })
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&amp;/gi, "&");
}

// Пропускает только разрешённые теги и безопасные атрибуты.
function filterDocTags(html) {
  return String(html || "")
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(/<(script|style)[^>]*>[\s\S]*?<\/\1>/gi, "")
    .replace(/<(\/?)([a-zA-Z0-9]+)((?:[^>"']|"[^"]*"|'[^']*')*)>/g, (_m, slash, tag, attrs) => {
      const name = tag.toLowerCase();
      if (!ALLOWED_DOC_TAGS.has(name)) return "";
      if (slash) return `</${name}>`;
      let keep = "";
      if (name === "a") {
        let href = (attrs.match(/href="([^"]*)"/i) || [])[1] || "";
        const redirect = href.match(/^https?:\/\/www\.google\.com\/url\?q=([^&]+)/);
        if (redirect) {
          try { href = decodeURIComponent(redirect[1]); } catch (_e) { /* keep as-is */ }
        }
        if (/^https?:\/\//i.test(href)) {
          keep = ` href="${escapeHtml(href)}" target="_blank" rel="noreferrer noopener"`;
        }
      }
      if (name === "img") {
        const src = (attrs.match(/src="([^"]*)"/i) || [])[1] || "";
        if (!/^https?:\/\//i.test(src)) return "";
        const alt = (attrs.match(/alt="([^"]*)"/i) || [])[1] || "";
        keep = ` src="${escapeHtml(src)}" alt="${escapeHtml(alt)}" style="max-width:100%;height:auto;"`;
      }
      if (name === "td" || name === "th") {
        const colspan = (attrs.match(/colspan="(\d+)"/i) || [])[1];
        const rowspan = (attrs.match(/rowspan="(\d+)"/i) || [])[1];
        if (colspan) keep += ` colspan="${colspan}"`;
        if (rowspan) keep += ` rowspan="${rowspan}"`;
      }
      return `<${name}${keep}>`;
    })
    .replace(/<p>(?:\s|&nbsp;)*<\/p>/gi, "");
}

function htmlToPlainText(html) {
  const text = String(html || "")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<hr[^>]*>/gi, "\n──────────\n")
    .replace(/<li[^>]*>/gi, " — ")
    .replace(/<\/(p|h[1-6]|li|tr|blockquote|div)>/gi, "\n")
    .replace(/<[^>]+>/g, "");
  return decodeEntities(text)
    .replace(/[ \t]+\n/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

// Разбирает HTML-экспорт Google Docs: классы жирности/курсива превращает в теги.
function parseGoogleDocHtml(fullHtml) {
  const titleMatch = fullHtml.match(/<title>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? decodeEntities(titleMatch[1]).trim() : "";

  const styleText = (fullHtml.match(/<style[^>]*>([\s\S]*?)<\/style>/gi) || [])
    .map((block) => block.replace(/<\/?style[^>]*>/gi, ""))
    .join("\n");

  const boldClasses = new Set();
  const italicClasses = new Set();
  const underlineClasses = new Set();
  const ruleRegex = /\.([a-zA-Z0-9_-]+)\s*\{([^}]*)\}/g;
  let rule;
  while ((rule = ruleRegex.exec(styleText)) !== null) {
    const [, className, body] = rule;
    if (/font-weight\s*:\s*(700|bold)/i.test(body)) boldClasses.add(className);
    if (/font-style\s*:\s*italic/i.test(body)) italicClasses.add(className);
    if (/text-decoration\s*:[^;]*underline/i.test(body)) underlineClasses.add(className);
  }

  const bodyMatch = fullHtml.match(/<body[^>]*>([\s\S]*?)<\/body>/i);
  let body = bodyMatch ? bodyMatch[1] : fullHtml;

  // Итеративно разворачиваем "листовые" span-ы (без вложенных span).
  for (let pass = 0; pass < 30; pass++) {
    const next = body.replace(
      /<span\b([^>]*)>((?:(?!<\/?span\b)[\s\S])*?)<\/span>/gi,
      (_m, attrs, inner) => {
        const classAttr = (attrs.match(/class="([^"]*)"/i) || [])[1] || "";
        const classes = classAttr.split(/\s+/).filter(Boolean);
        let open = "";
        let close = "";
        if (classes.some((c) => boldClasses.has(c))) { open += "<strong>"; close = "</strong>" + close; }
        if (classes.some((c) => italicClasses.has(c))) { open += "<em>"; close = "</em>" + close; }
        if (classes.some((c) => underlineClasses.has(c))) { open += "<u>"; close = "</u>" + close; }
        return open + inner + close;
      }
    );
    if (next === body) break;
    body = next;
  }

  const html = filterDocTags(body);
  return { title, html, text: htmlToPlainText(html) };
}

// Собирает HTML из JSON-ответа Apps Script Web App (формат death-korps-of-krieg).
function buildDocFromScriptPayload(data) {
  const title = typeof data.title === "string" ? data.title : "";

  if (Array.isArray(data.sections) && data.sections.length) {
    const html = data.sections.map((section) => {
      const heading = escapeHtml(section.heading || "Без названия");
      const rich = section.contentHtml || section.content_html || section.html || section.bodyHtml || section.body_html || "";
      const bodyHtml = rich
        ? filterDocTags(rich)
        : String(section.content || "")
            .replace(/\r\n/g, "\n")
            .split(/\n{2,}/)
            .map((p) => p.trim())
            .filter(Boolean)
            .map((p) => `<p>${escapeHtml(p)}</p>`)
            .join("");
      return `<h2>${heading}</h2>${bodyHtml || "<p>[ПУСТО]</p>"}`;
    }).join("");
    return { title, html, text: htmlToPlainText(html) };
  }

  const rich = data.contentHtml || data.content_html || data.html;
  if (typeof rich === "string") {
    const html = filterDocTags(rich);
    return { title, html, text: htmlToPlainText(html) };
  }

  if (typeof data.content === "string") {
    const html = String(data.content)
      .replace(/\r\n/g, "\n")
      .split(/\n{2,}/)
      .map((p) => p.trim())
      .filter(Boolean)
      .map((p) => `<p>${escapeHtml(p)}</p>`)
      .join("");
    return { title, html, text: data.content.trim() };
  }

  throw new Error("JSON получен, но поля content или sections отсутствуют.");
}

function resolveSourceUrl(rawUrl) {
  const url = String(rawUrl || "").trim();
  const gdoc = url.match(/^https?:\/\/docs\.google\.com\/document\/d\/([a-zA-Z0-9_-]+)/);
  if (gdoc) {
    return { type: "gdoc", url: `https://docs.google.com/document/d/${gdoc[1]}/export?format=html` };
  }
  if (/^https?:\/\/script\.google(?:usercontent)?\.com\//.test(url)) {
    return { type: "script", url };
  }
  return { type: "raw", url };
}

async function fetchExternalDoc(sourceUrl) {
  const cached = externalDocCache.get(sourceUrl);
  if (cached && cached.expiresAt > Date.now()) {
    return cached.data;
  }

  const resolved = resolveSourceUrl(sourceUrl);
  const response = await fetch(resolved.url, {
    method: "GET",
    headers: { Accept: resolved.type === "script" ? "application/json" : "text/html,application/json" },
    redirect: "follow"
  });

  if (!response.ok) {
    throw new Error(`Внешний архив ответил HTTP ${response.status}. Проверьте доступ к документу по ссылке.`);
  }

  const rawText = await response.text();
  let data;

  if (resolved.type === "gdoc") {
    data = parseGoogleDocHtml(rawText);
  } else {
    try {
      data = buildDocFromScriptPayload(JSON.parse(rawText));
    } catch (error) {
      if (resolved.type === "script") {
        throw new Error("Ответ web app не является валидным JSON (формат death-korps-of-krieg).");
      }
      if (/<html[\s>]/i.test(rawText)) {
        data = parseGoogleDocHtml(rawText);
      } else {
        data = { title: "", html: null, text: rawText.trim() };
      }
    }
  }

  externalDocCache.set(sourceUrl, { data, expiresAt: Date.now() + EXTERNAL_DOC_CACHE_TTL_MS });
  return data;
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

    let externalDoc = null;
    let syncError = null;
    if (article.source_url) {
      try {
        externalDoc = await fetchExternalDoc(article.source_url);
      } catch (error) {
        syncError = error.message;
      }
    }

    res.json({
      path: article.path,
      title: article.title,
      minAccess: article.min_access,
      content: externalDoc ? externalDoc.text : article.content,
      html: externalDoc ? externalDoc.html : null,
      sourceUrl: article.source_url || null,
      sourceTitle: externalDoc ? externalDoc.title : null,
      syncError,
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
      sourceUrl: article.source_url || null,
      updatedAt: article.updated_at
    }))
  });
}));

app.post("/api/admin/articles", requireAdmin(async (req, res) => {
  const articlePath = normalizeArticlePath(req.body?.path);
  const title = String(req.body?.title || "").trim().slice(0, 200);
  const minAccess = Number(req.body?.minAccess);
  const content = String(req.body?.content || "");
  const sourceUrlRaw = String(req.body?.sourceUrl || "").trim().slice(0, 500);
  const sourceUrl = sourceUrlRaw && /^https?:\/\//i.test(sourceUrlRaw) ? sourceUrlRaw : null;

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
  if (sourceUrlRaw && !sourceUrl) {
    res.status(400).json({ error: "sourceUrl ДОЛЖЕН НАЧИНАТЬСЯ С http(s)://" });
    return;
  }

  const article = await store.upsertArticle({ path: articlePath, title, minAccess, content, sourceUrl });
  res.json({
    file: {
      path: article.path,
      title: article.title,
      minAccess: article.min_access,
      sourceUrl: article.source_url || null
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
