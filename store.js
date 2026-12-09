// Хранилище данных когитатора: PostgreSQL (Railway) или in-memory fallback,
// если DATABASE_URL не задан (локальная разработка без базы).

const { Pool } = require("pg");
const { SEED_ARTICLES } = require("./seed-data");

const DATABASE_URL = process.env.DATABASE_URL || "";
const isPostgresEnabled = Boolean(DATABASE_URL);

const pool = isPostgresEnabled
  ? new Pool({
      connectionString: DATABASE_URL,
      ssl: DATABASE_URL.includes("localhost")
        ? false
        : { rejectUnauthorized: false }
    })
  : null;

// ===== In-memory fallback =====
const memory = {
  users: new Map(), // username -> user
  sessions: new Map(), // token -> session
  articles: new Map(), // path -> article
  nextUserId: 1,
  nextArticleId: 1
};

function nowIso() {
  return new Date().toISOString();
}

async function init() {
  if (!isPostgresEnabled) {
    for (const article of SEED_ARTICLES) {
      if (!memory.articles.has(article.path)) {
        memory.articles.set(article.path, {
          id: memory.nextArticleId++,
          path: article.path,
          title: article.title,
          min_access: article.minAccess,
          content: article.content,
          source_url: article.sourceUrl || null,
          created_at: nowIso(),
          updated_at: nowIso()
        });
      }
    }
    return { postgres: false };
  }

  await pool.query(`
    CREATE TABLE IF NOT EXISTS cogitator_users (
      id SERIAL PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      display_name TEXT NOT NULL,
      access_level INTEGER NOT NULL DEFAULT 1,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS cogitator_sessions (
      token TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES cogitator_users(id) ON DELETE CASCADE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      expires_at TIMESTAMPTZ NOT NULL
    );
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS cogitator_articles (
      id SERIAL PRIMARY KEY,
      path TEXT UNIQUE NOT NULL,
      title TEXT NOT NULL,
      min_access INTEGER NOT NULL DEFAULT 1,
      content TEXT NOT NULL DEFAULT '',
      source_url TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  await pool.query("ALTER TABLE cogitator_articles ADD COLUMN IF NOT EXISTS source_url TEXT");

  for (const article of SEED_ARTICLES) {
    await pool.query(
      `INSERT INTO cogitator_articles (path, title, min_access, content, source_url)
       VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT (path) DO NOTHING`,
      [article.path, article.title, article.minAccess, article.content, article.sourceUrl || null]
    );
  }

  return { postgres: true };
}

// ===== Пользователи =====

async function getUserByUsername(username) {
  if (!isPostgresEnabled) {
    return memory.users.get(username) || null;
  }
  const { rows } = await pool.query(
    "SELECT * FROM cogitator_users WHERE username = $1",
    [username]
  );
  return rows[0] || null;
}

async function getUserById(id) {
  if (!isPostgresEnabled) {
    for (const user of memory.users.values()) {
      if (user.id === id) return user;
    }
    return null;
  }
  const { rows } = await pool.query("SELECT * FROM cogitator_users WHERE id = $1", [id]);
  return rows[0] || null;
}

async function countUsers() {
  if (!isPostgresEnabled) {
    return memory.users.size;
  }
  const { rows } = await pool.query("SELECT COUNT(*)::int AS count FROM cogitator_users");
  return rows[0].count;
}

async function createUser({ username, passwordHash, displayName, accessLevel }) {
  if (!isPostgresEnabled) {
    if (memory.users.has(username)) {
      const error = new Error("duplicate");
      error.code = "23505";
      throw error;
    }
    const user = {
      id: memory.nextUserId++,
      username,
      password_hash: passwordHash,
      display_name: displayName,
      access_level: accessLevel,
      created_at: nowIso()
    };
    memory.users.set(username, user);
    return user;
  }
  const { rows } = await pool.query(
    `INSERT INTO cogitator_users (username, password_hash, display_name, access_level)
     VALUES ($1, $2, $3, $4) RETURNING *`,
    [username, passwordHash, displayName, accessLevel]
  );
  return rows[0];
}

async function listUsers() {
  if (!isPostgresEnabled) {
    return Array.from(memory.users.values()).sort((a, b) => a.id - b.id);
  }
  const { rows } = await pool.query(
    "SELECT id, username, display_name, access_level, created_at FROM cogitator_users ORDER BY id"
  );
  return rows;
}

async function setUserAccessLevel(username, accessLevel) {
  if (!isPostgresEnabled) {
    const user = memory.users.get(username);
    if (!user) return null;
    user.access_level = accessLevel;
    return user;
  }
  const { rows } = await pool.query(
    "UPDATE cogitator_users SET access_level = $2 WHERE username = $1 RETURNING *",
    [username, accessLevel]
  );
  return rows[0] || null;
}

async function deleteUser(username) {
  if (!isPostgresEnabled) {
    const user = memory.users.get(username);
    if (!user) return false;
    memory.users.delete(username);
    for (const [token, session] of memory.sessions) {
      if (session.user_id === user.id) memory.sessions.delete(token);
    }
    return true;
  }
  const { rowCount } = await pool.query(
    "DELETE FROM cogitator_users WHERE username = $1",
    [username]
  );
  return rowCount > 0;
}

// ===== Сессии =====

async function createSession({ token, userId, expiresAt }) {
  if (!isPostgresEnabled) {
    memory.sessions.set(token, { token, user_id: userId, expires_at: expiresAt, created_at: nowIso() });
    return;
  }
  await pool.query(
    "INSERT INTO cogitator_sessions (token, user_id, expires_at) VALUES ($1, $2, $3)",
    [token, userId, expiresAt]
  );
}

async function getSession(token) {
  if (!isPostgresEnabled) {
    const session = memory.sessions.get(token);
    if (!session) return null;
    if (new Date(session.expires_at) < new Date()) {
      memory.sessions.delete(token);
      return null;
    }
    return session;
  }
  const { rows } = await pool.query(
    "SELECT * FROM cogitator_sessions WHERE token = $1 AND expires_at > NOW()",
    [token]
  );
  return rows[0] || null;
}

async function deleteSession(token) {
  if (!isPostgresEnabled) {
    memory.sessions.delete(token);
    return;
  }
  await pool.query("DELETE FROM cogitator_sessions WHERE token = $1", [token]);
}

// ===== Записи (статьи) =====

async function listArticles(maxAccessLevel) {
  if (!isPostgresEnabled) {
    return Array.from(memory.articles.values())
      .filter((article) => article.min_access <= maxAccessLevel)
      .sort((a, b) => a.path.localeCompare(b.path));
  }
  const { rows } = await pool.query(
    `SELECT id, path, title, min_access, created_at, updated_at
     FROM cogitator_articles WHERE min_access <= $1 ORDER BY path`,
    [maxAccessLevel]
  );
  return rows;
}

async function listAllArticles() {
  if (!isPostgresEnabled) {
    return Array.from(memory.articles.values()).sort((a, b) => a.path.localeCompare(b.path));
  }
  const { rows } = await pool.query(
    `SELECT id, path, title, min_access, source_url, created_at, updated_at
     FROM cogitator_articles ORDER BY path`
  );
  return rows;
}

async function getArticle(path) {
  if (!isPostgresEnabled) {
    return memory.articles.get(path) || null;
  }
  const { rows } = await pool.query(
    "SELECT * FROM cogitator_articles WHERE path = $1",
    [path]
  );
  return rows[0] || null;
}

async function upsertArticle({ path, title, minAccess, content, sourceUrl }) {
  if (!isPostgresEnabled) {
    const existing = memory.articles.get(path);
    const article = {
      id: existing ? existing.id : memory.nextArticleId++,
      path,
      title,
      min_access: minAccess,
      content,
      source_url: sourceUrl || null,
      created_at: existing ? existing.created_at : nowIso(),
      updated_at: nowIso()
    };
    memory.articles.set(path, article);
    return article;
  }
  const { rows } = await pool.query(
    `INSERT INTO cogitator_articles (path, title, min_access, content, source_url)
     VALUES ($1, $2, $3, $4, $5)
     ON CONFLICT (path) DO UPDATE
       SET title = EXCLUDED.title,
           min_access = EXCLUDED.min_access,
           content = EXCLUDED.content,
           source_url = EXCLUDED.source_url,
           updated_at = NOW()
     RETURNING *`,
    [path, title, minAccess, content, sourceUrl || null]
  );
  return rows[0];
}

async function deleteArticle(path) {
  if (!isPostgresEnabled) {
    return memory.articles.delete(path);
  }
  const { rowCount } = await pool.query(
    "DELETE FROM cogitator_articles WHERE path = $1",
    [path]
  );
  return rowCount > 0;
}

module.exports = {
  isPostgresEnabled,
  init,
  getUserByUsername,
  getUserById,
  countUsers,
  createUser,
  listUsers,
  setUserAccessLevel,
  deleteUser,
  createSession,
  getSession,
  deleteSession,
  listArticles,
  listAllArticles,
  getArticle,
  upsertArticle,
  deleteArticle
};
