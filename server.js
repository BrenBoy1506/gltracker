const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const PORT = process.env.PORT || 3000;
const ROOT = __dirname;

const INDEX_FILE = path.join(ROOT, "index.html");
const HOME_FILE = path.join(ROOT, "home.html");
const ACCOUNT_SETTINGS_FILE = path.join(ROOT, "account-settings.html");
const ADMIN_FILE = path.join(ROOT, "admin.html");
const LOGS_FILE_PAGE = path.join(ROOT, "logs.html");
const CALORIES_FILE_PAGE = path.join(ROOT, "calories.html");
const CLIENTS_FILE_PAGE = path.join(ROOT, "clients.html");
const CLIENT_PROFILE_FILE_PAGE = path.join(ROOT, "client-profile.html");
const SOCIAL_THEME_FILE = path.join(ROOT, "social-theme.css");

const USERS_FILE = path.join(ROOT, "users.json");
const SITE_LOGS_FILE = path.join(ROOT, "logs.json");
const CALORIES_DATA_FILE = path.join(ROOT, "calories.json");

const SESSION_COOKIE_NAME = "simhub_session";
const SESSION_IDLE_TIMEOUT_MS = 8 * 60 * 60 * 1000;
const SESSION_CLEANUP_INTERVAL_MS = 5 * 60 * 1000;
const LOGIN_RATE_LIMIT_WINDOW_MS = 10 * 60 * 1000;
const LOGIN_RATE_LIMIT_MAX_ATTEMPTS = 15;
const PASSWORD_RATE_LIMIT_WINDOW_MS = 10 * 60 * 1000;
const PASSWORD_RATE_LIMIT_MAX_ATTEMPTS = 10;
const MIN_PASSWORD_LENGTH = 6;

const ADMIN_MANAGED_RANKS = ["Admin", "Trainer", "User"];

const appSessions = new Map();
const authRateLimits = new Map();
let lastSessionCleanupAt = 0;

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    "Content-Type": "application/json",
    "Content-Length": Buffer.byteLength(body)
  });
  res.end(body);
}

function sendFile(res, filePath, contentType = "text/html; charset=utf-8") {
  fs.readFile(filePath, (error, data) => {
    if (error) {
      sendJson(res, 500, { message: "Failed to load file." });
      return;
    }

    const headers = {
      "Content-Type": contentType,
      "Content-Length": data.length
    };

    if (String(contentType || "").toLowerCase().includes("text/html")) {
      headers["Cache-Control"] = "no-store";
    }

    res.writeHead(200, headers);
    res.end(data);
  });
}

function parseCookies(req) {
  const raw = req.headers.cookie || "";
  const cookies = {};

  raw.split(";").forEach((part) => {
    const [key, ...rest] = part.trim().split("=");

    if (!key) {
      return;
    }

    cookies[key] = decodeURIComponent(rest.join("="));
  });

  return cookies;
}

function isSecureRequest(req) {
  return Boolean(req?.socket?.encrypted) || String(req?.headers?.["x-forwarded-proto"] || "").toLowerCase() === "https";
}

function setCommonSecurityHeaders(res) {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "same-origin");
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
}

function setSessionCookie(req, res, sessionId) {
  const secureFlag = isSecureRequest(req) ? "; Secure" : "";
  res.setHeader(
    "Set-Cookie",
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(sessionId)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${Math.floor(SESSION_IDLE_TIMEOUT_MS / 1000)}${secureFlag}`
  );
}

function clearSessionCookie(res) {
  res.setHeader("Set-Cookie", `${SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`);
}

function getSessionId(req) {
  const cookies = parseCookies(req);
  return cookies[SESSION_COOKIE_NAME] || null;
}

function createRandomId() {
  return crypto.randomBytes(24).toString("hex");
}

function normalizeUserRank(rank) {
  const normalizedRank = String(rank || "").trim().toLowerCase();

  if (!normalizedRank) {
    return "Unassigned";
  }

  if (normalizedRank === "admin" || normalizedRank === "developer") {
    return "Admin";
  }

  if (normalizedRank === "trainer" || normalizedRank === "lead" || normalizedRank === "sim lead" || normalizedRank === "sim expert") {
    return "Trainer";
  }

  if (normalizedRank === "user") {
    return "User";
  }

  return String(rank || "").trim() || "Unassigned";
}

function isAdminRank(rank) {
  return normalizeUserRank(rank) === "Admin";
}

function isTrainerRank(rank) {
  return normalizeUserRank(rank) === "Trainer";
}

function hasAdminAccess(rank) {
  return isAdminRank(rank) || isTrainerRank(rank);
}

function hasLogsAccess(rank) {
  return isAdminRank(rank);
}

function getAllowedManagedRanksForUserRank(rank) {
  if (isAdminRank(rank)) {
    return [...ADMIN_MANAGED_RANKS];
  }

  if (isTrainerRank(rank)) {
    return ["User"];
  }

  return [];
}

function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
  const normalizedPassword = String(password || "");
  const passwordHash = crypto.pbkdf2Sync(normalizedPassword, salt, 100000, 64, "sha512").toString("hex");
  return { salt, passwordHash };
}

function verifyPassword(password, salt, expectedHash) {
  const { passwordHash } = hashPassword(password, salt);
  return crypto.timingSafeEqual(Buffer.from(passwordHash, "hex"), Buffer.from(String(expectedHash || ""), "hex"));
}

function toDisplayName(email) {
  const localPart = String(email || "").split("@")[0] || "";
  const parts = localPart.split(/[._-]+/).filter(Boolean);

  if (parts.length === 0) {
    return "User";
  }

  return parts.map((part) => part.charAt(0).toUpperCase() + part.slice(1).toLowerCase()).join(" ");
}

function safeReadJson(filePath, fallback) {
  if (!fs.existsSync(filePath)) {
    return fallback;
  }

  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, "utf8"));
    return parsed;
  } catch (error) {
    return fallback;
  }
}

function safeWriteJson(filePath, value) {
  fs.writeFileSync(filePath, JSON.stringify(value, null, 2), "utf8");
}

function readUsers() {
  const parsed = safeReadJson(USERS_FILE, []);
  if (!Array.isArray(parsed)) {
    return [];
  }

  return parsed.map((user) => {
    const normalizedRank = normalizeUserRank(user?.rank);
    const trainer = normalizedRank === "User" ? String(user?.trainer || "").trim().toLowerCase() : "";

    return {
      ...user,
      rank: normalizedRank,
      trainer
    };
  });
}

function writeUsers(users) {
  safeWriteJson(USERS_FILE, Array.isArray(users) ? users : []);
}

function ensureUsersSchema() {
  const users = readUsers();
  writeUsers(users);
}

function readSiteLogs() {
  const parsed = safeReadJson(SITE_LOGS_FILE, []);
  if (!Array.isArray(parsed)) {
    return [];
  }

  return parsed
    .filter((entry) => entry && typeof entry === "object")
    .sort((left, right) => {
      const leftTime = Date.parse(left.timestamp || "") || 0;
      const rightTime = Date.parse(right.timestamp || "") || 0;
      return rightTime - leftTime;
    });
}

function appendSiteLog(entry) {
  const existing = safeReadJson(SITE_LOGS_FILE, []);
  const logs = Array.isArray(existing) ? existing : [];
  logs.unshift({
    id: createRandomId(),
    action: String(entry?.action || "Action").trim(),
    actorEmail: String(entry?.actorEmail || "System").trim(),
    targetType: String(entry?.targetType || "").trim(),
    targetName: String(entry?.targetName || "").trim(),
    details: String(entry?.details || "").trim(),
    timestamp: new Date().toISOString()
  });

  safeWriteJson(SITE_LOGS_FILE, logs.slice(0, 2000));
}

function readCalorieEntries() {
  const parsed = safeReadJson(CALORIES_DATA_FILE, []);
  return Array.isArray(parsed) ? parsed : [];
}

function writeCalorieEntries(entries) {
  safeWriteJson(CALORIES_DATA_FILE, Array.isArray(entries) ? entries : []);
}

function normalizeDateOnly(value) {
  const raw = String(value || "").trim();
  if (/^\d{4}-\d{2}-\d{2}$/.test(raw)) {
    return raw;
  }

  const parsed = new Date(raw);
  if (Number.isNaN(parsed.getTime())) {
    const now = new Date();
    return now.toISOString().slice(0, 10);
  }

  return parsed.toISOString().slice(0, 10);
}

function getRequestIp(req) {
  const forwardedFor = String(req?.headers?.["x-forwarded-for"] || "").split(",")[0].trim();
  return forwardedFor || String(req?.socket?.remoteAddress || "unknown").trim() || "unknown";
}

function enforceRateLimit(req, res, scope, options = {}) {
  const windowMs = Number(options.windowMs) || LOGIN_RATE_LIMIT_WINDOW_MS;
  const maxAttempts = Number(options.maxAttempts) || LOGIN_RATE_LIMIT_MAX_ATTEMPTS;
  const key = `${scope}:${getRequestIp(req)}`;
  const now = Date.now();
  const recentAttempts = (authRateLimits.get(key) || []).filter((timestamp) => now - timestamp < windowMs);

  if (recentAttempts.length >= maxAttempts) {
    const retryAfterSeconds = Math.max(1, Math.ceil((windowMs - (now - recentAttempts[0])) / 1000));
    res.setHeader("Retry-After", String(retryAfterSeconds));
    sendJson(res, 429, { message: options.message || "Too many requests. Please try again later." });
    return false;
  }

  recentAttempts.push(now);
  authRateLimits.set(key, recentAttempts);
  return true;
}

function cleanupExpiredState(force = false) {
  const now = Date.now();

  if (!force && now - lastSessionCleanupAt < SESSION_CLEANUP_INTERVAL_MS) {
    return;
  }

  lastSessionCleanupAt = now;

  for (const [sessionId, session] of appSessions.entries()) {
    const lastSeenAt = Date.parse(session?.lastSeenAt || "") || 0;

    if (!lastSeenAt || now - lastSeenAt >= SESSION_IDLE_TIMEOUT_MS) {
      appSessions.delete(sessionId);
    }
  }

  for (const [key, attempts] of authRateLimits.entries()) {
    const activeAttempts = (attempts || []).filter((timestamp) => now - timestamp < Math.max(LOGIN_RATE_LIMIT_WINDOW_MS, PASSWORD_RATE_LIMIT_WINDOW_MS));

    if (activeAttempts.length === 0) {
      authRateLimits.delete(key);
      continue;
    }

    authRateLimits.set(key, activeAttempts);
  }
}

function readRequestBody(req, callback) {
  let rawBody = "";

  req.on("data", (chunk) => {
    rawBody += chunk;

    if (rawBody.length > 1_000_000) {
      req.destroy();
    }
  });

  req.on("end", () => {
    if (!rawBody.trim()) {
      callback(null, {});
      return;
    }

    try {
      callback(null, JSON.parse(rawBody));
    } catch (error) {
      callback(error);
    }
  });
}

function getCurrentSession(req) {
  cleanupExpiredState();
  const sessionId = getSessionId(req);

  if (!sessionId) {
    return null;
  }

  const session = appSessions.get(sessionId);
  if (!session) {
    return null;
  }

  session.lastSeenAt = new Date().toISOString();
  appSessions.set(sessionId, session);
  return { sessionId, ...session };
}

function requireAuthenticatedUser(req, res) {
  const session = getCurrentSession(req);

  if (!session || !session.email) {
    sendJson(res, 401, { message: "Unauthorized." });
    return null;
  }

  const users = readUsers();
  const user = users.find((entry) => String(entry?.email || "").trim().toLowerCase() === session.email.toLowerCase());

  if (!user) {
    sendJson(res, 401, { message: "Unauthorized." });
    return null;
  }

  return user;
}

function handleGetHome(req, res) {
  const user = requireAuthenticatedUser(req, res);
  if (!user) {
    return;
  }

  sendFile(res, HOME_FILE);
}

function handleGetAdmin(req, res) {
  const user = requireAuthenticatedUser(req, res);
  if (!user) {
    return;
  }

  if (!hasAdminAccess(user.rank)) {
    sendJson(res, 403, { message: "Forbidden." });
    return;
  }

  sendFile(res, ADMIN_FILE);
}

function handleGetLogsPage(req, res) {
  const user = requireAuthenticatedUser(req, res);
  if (!user) {
    return;
  }

  if (!hasLogsAccess(user.rank)) {
    sendJson(res, 403, { message: "Forbidden." });
    return;
  }

  sendFile(res, LOGS_FILE_PAGE);
}

function handleGetAccountSettings(req, res) {
  const user = requireAuthenticatedUser(req, res);
  if (!user) {
    return;
  }

  sendFile(res, ACCOUNT_SETTINGS_FILE);
}

function handleGetCaloriesPage(req, res) {
  const user = requireAuthenticatedUser(req, res);
  if (!user) {
    return;
  }

  sendFile(res, CALORIES_FILE_PAGE);
}

function handleGetClientsPage(req, res) {
  const user = requireAuthenticatedUser(req, res);
  if (!user) {
    return;
  }

  if (!isTrainerRank(user.rank)) {
    sendJson(res, 403, { message: "Forbidden." });
    return;
  }

  sendFile(res, CLIENTS_FILE_PAGE);
}

function handleGetClientProfilePage(req, res) {
  const user = requireAuthenticatedUser(req, res);
  if (!user) {
    return;
  }

  if (!isTrainerRank(user.rank)) {
    sendJson(res, 403, { message: "Forbidden." });
    return;
  }

  sendFile(res, CLIENT_PROFILE_FILE_PAGE);
}

function handleGetProfilePage(req, res) {
  const user = requireAuthenticatedUser(req, res);
  if (!user) {
    return;
  }

  sendFile(res, CLIENT_PROFILE_FILE_PAGE);
}

function processLogin(req, res) {
  if (!enforceRateLimit(req, res, "login", { windowMs: LOGIN_RATE_LIMIT_WINDOW_MS, maxAttempts: LOGIN_RATE_LIMIT_MAX_ATTEMPTS })) {
    return;
  }

  readRequestBody(req, (error, body) => {
    if (error) {
      sendJson(res, 400, { message: "Invalid JSON payload." });
      return;
    }

    const email = String(body?.email || "").trim().toLowerCase();
    const password = String(body?.password || "");

    if (!email || !password) {
      sendJson(res, 400, { message: "Email and password are required." });
      return;
    }

    const users = readUsers();
    const user = users.find((entry) => String(entry?.email || "").trim().toLowerCase() === email);

    if (!user || !user.salt || !user.passwordHash || !verifyPassword(password, user.salt, user.passwordHash)) {
      sendJson(res, 401, { message: "Invalid email or password." });
      return;
    }

    const sessionId = createRandomId();
    appSessions.set(sessionId, {
      email,
      lastSeenAt: new Date().toISOString()
    });

    setSessionCookie(req, res, sessionId);

    appendSiteLog({
      action: "Logged in",
      actorEmail: email,
      targetType: "Session",
      targetName: email,
      details: "User signed in."
    });

    sendJson(res, 200, {
      message: "Login successful.",
      email,
      displayName: String(user.displayName || "").trim() || toDisplayName(email),
      rank: normalizeUserRank(user.rank),
      redirectTo: "/home"
    });
  });
}

function processLogout(req, res) {
  const session = getCurrentSession(req);

  if (session?.sessionId) {
    appSessions.delete(session.sessionId);

    appendSiteLog({
      action: "Logged out",
      actorEmail: session.email,
      targetType: "Session",
      targetName: session.email,
      details: "User signed out."
    });
  }

  clearSessionCookie(res);
  sendJson(res, 200, { message: "Logged out." });
}

function processGetProfile(req, res) {
  const user = requireAuthenticatedUser(req, res);
  if (!user) {
    return;
  }

  const users = readUsers();
  const trainerEmail = String(user.trainer || "").trim().toLowerCase();
  const trainerUser = trainerEmail
    ? users.find((entry) => String(entry?.email || "").trim().toLowerCase() === trainerEmail)
    : null;
  const trainerName = trainerUser
    ? (String(trainerUser.displayName || "").trim() || toDisplayName(trainerUser.email))
    : "";

  sendJson(res, 200, {
    email: String(user.email || "").trim().toLowerCase(),
    displayName: String(user.displayName || "").trim() || toDisplayName(user.email),
    rank: normalizeUserRank(user.rank),
    trainer: trainerEmail,
    trainerName,
    dailyCalories: Number.isFinite(Number(user.dailyCalories)) ? Number(user.dailyCalories) : null,
    createdAt: user.createdAt || null,
    updatedAt: user.updatedAt || null
  });
}

function resolveAccessibleAccountSettingsTarget(currentUser, requestedEmail) {
  const users = readUsers();
  const currentEmail = String(currentUser?.email || "").trim().toLowerCase();
  const targetEmail = String(requestedEmail || currentEmail).trim().toLowerCase();
  const targetUser = users.find((entry) => String(entry?.email || "").trim().toLowerCase() === targetEmail);

  if (!targetUser) {
    return { error: { status: 404, message: "User not found." } };
  }

  const isSelf = targetEmail === currentEmail;
  const isAssignedTrainer = isTrainerRank(currentUser.rank)
    && normalizeUserRank(targetUser.rank) === "User"
    && String(targetUser.trainer || "").trim().toLowerCase() === currentEmail;

  if (!isSelf && !isAssignedTrainer) {
    return { error: { status: 403, message: "Forbidden." } };
  }

  const trainerEmail = String(targetUser.trainer || "").trim().toLowerCase();
  const trainerUser = trainerEmail
    ? users.find((entry) => String(entry?.email || "").trim().toLowerCase() === trainerEmail)
    : null;
  const trainerName = trainerUser
    ? (String(trainerUser.displayName || "").trim() || toDisplayName(trainerUser.email))
    : "";

  return {
    users,
    targetUser,
    targetEmail,
    trainerEmail,
    trainerName,
    isSelf,
    canChangePassword: isSelf
  };
}

function processGetAccountSettingsProfile(req, res, requestUrl) {
  const currentUser = requireAuthenticatedUser(req, res);
  if (!currentUser) {
    return;
  }

  const requestedEmail = String(requestUrl.searchParams.get("email") || "").trim().toLowerCase();
  const resolved = resolveAccessibleAccountSettingsTarget(currentUser, requestedEmail);

  if (resolved.error) {
    sendJson(res, resolved.error.status, { message: resolved.error.message });
    return;
  }

  const { targetUser, targetEmail, trainerEmail, trainerName, isSelf, canChangePassword } = resolved;

  sendJson(res, 200, {
    email: targetEmail,
    displayName: String(targetUser.displayName || "").trim() || toDisplayName(targetUser.email),
    rank: normalizeUserRank(targetUser.rank),
    trainer: trainerEmail,
    trainerName,
    createdAt: targetUser.createdAt || null,
    updatedAt: targetUser.updatedAt || null,
    isSelf,
    canChangePassword
  });
}

function processChangePassword(req, res) {
  const currentUser = requireAuthenticatedUser(req, res);
  if (!currentUser) {
    return;
  }

  if (!enforceRateLimit(req, res, "change-password", { windowMs: PASSWORD_RATE_LIMIT_WINDOW_MS, maxAttempts: PASSWORD_RATE_LIMIT_MAX_ATTEMPTS })) {
    return;
  }

  readRequestBody(req, (error, body) => {
    if (error) {
      sendJson(res, 400, { message: "Invalid JSON payload." });
      return;
    }

    const currentPassword = String(body?.currentPassword || "");
    const newPassword = String(body?.newPassword || "");

    if (!currentPassword || !newPassword) {
      sendJson(res, 400, { message: "Current and new passwords are required." });
      return;
    }

    if (newPassword.length < MIN_PASSWORD_LENGTH) {
      sendJson(res, 400, { message: "New password must be at least 6 characters." });
      return;
    }

    const users = readUsers();
    const userIndex = users.findIndex((entry) => String(entry?.email || "").trim().toLowerCase() === String(currentUser.email || "").trim().toLowerCase());

    if (userIndex === -1) {
      sendJson(res, 404, { message: "User not found." });
      return;
    }

    const existingUser = users[userIndex];

    if (!verifyPassword(currentPassword, existingUser.salt, existingUser.passwordHash)) {
      sendJson(res, 401, { message: "Current password is incorrect." });
      return;
    }

    const { salt, passwordHash } = hashPassword(newPassword);
    users[userIndex] = {
      ...existingUser,
      salt,
      passwordHash,
      updatedAt: new Date().toISOString()
    };
    writeUsers(users);

    appendSiteLog({
      action: "Changed password",
      actorEmail: currentUser.email,
      targetType: "User",
      targetName: currentUser.email,
      details: "Password updated."
    });

    sendJson(res, 200, { message: "Password updated successfully." });
  });
}

function processGetAdminUsers(req, res) {
  const currentUser = requireAuthenticatedUser(req, res);
  if (!currentUser) {
    return;
  }

  if (!hasAdminAccess(currentUser.rank)) {
    sendJson(res, 403, { message: "Forbidden." });
    return;
  }

  const users = readUsers();
  const normalizedCurrentRank = normalizeUserRank(currentUser.rank);
  const currentUserEmail = String(currentUser.email || "").trim().toLowerCase();

  const filteredUsers = users
    .filter((user) => {
      if (normalizedCurrentRank === "Trainer") {
        const userRank = normalizeUserRank(user.rank);
        const assignedTrainer = String(user.trainer || "").trim().toLowerCase();
        return userRank === "Trainer" || userRank === "Admin" || assignedTrainer === currentUserEmail;
      }

      return true;
    })
    .map((user) => ({
      email: String(user.email || "").trim().toLowerCase(),
      displayName: String(user.displayName || "").trim() || toDisplayName(user.email),
      rank: normalizeUserRank(user.rank),
      trainer: String(user.trainer || "").trim().toLowerCase(),
      createdAt: user.createdAt || null,
      updatedAt: user.updatedAt || null
    }))
    .sort((left, right) => left.email.localeCompare(right.email));

  sendJson(res, 200, {
    users: filteredUsers,
    currentUserEmail: String(currentUser.email || "").trim().toLowerCase(),
    currentUserTrainer: normalizeUserRank(currentUser.rank) === "Trainer" ? currentUserEmail : ""
  });
}

function processGetAdminTrainers(req, res, requestUrl) {
  const currentUser = requireAuthenticatedUser(req, res);
  if (!currentUser) {
    return;
  }

  if (!hasAdminAccess(currentUser.rank)) {
    sendJson(res, 403, { message: "Forbidden." });
    return;
  }

  const users = readUsers();
  const trainers = users
    .filter((user) => normalizeUserRank(user.rank) === "Trainer")
    .map((user) => ({
      email: String(user.email || "").trim().toLowerCase(),
      displayName: String(user.displayName || "").trim() || toDisplayName(user.email)
    }))
    .sort((left, right) => left.email.localeCompare(right.email));

  sendJson(res, 200, {
    trainers,
    currentUserEmail: String(currentUser.email || "").trim().toLowerCase()
  });
}

function processCreateAdminUser(req, res) {
  const currentUser = requireAuthenticatedUser(req, res);
  if (!currentUser) {
    return;
  }

  if (!hasAdminAccess(currentUser.rank)) {
    sendJson(res, 403, { message: "Forbidden." });
    return;
  }

  readRequestBody(req, (error, body) => {
    if (error) {
      sendJson(res, 400, { message: "Invalid JSON payload." });
      return;
    }

    const displayName = String(body?.displayName || "").trim();
    const email = String(body?.email || "").trim().toLowerCase();
    const password = String(body?.password || "");
    const requestedTrainer = String(body?.trainer || "").trim().toLowerCase();
    const requestedRank = normalizeUserRank(body?.rank);

    if (!displayName || !email || !password) {
      sendJson(res, 400, { message: "Display name, email, password, and rank are required." });
      return;
    }

    if (password.length < MIN_PASSWORD_LENGTH) {
      sendJson(res, 400, { message: "Password must be at least 6 characters." });
      return;
    }

    const allowedRanks = getAllowedManagedRanksForUserRank(currentUser.rank);
    const rank = allowedRanks.includes(requestedRank) ? requestedRank : "User";

    if (isTrainerRank(currentUser.rank) && rank !== "User") {
      sendJson(res, 403, { message: "Trainer users can only create User rank accounts." });
      return;
    }

    const users = readUsers();
    const alreadyExists = users.some((user) => String(user.email || "").trim().toLowerCase() === email);

    if (alreadyExists) {
      sendJson(res, 409, { message: "A user with this email already exists." });
      return;
    }

    const currentUserEmail = String(currentUser.email || "").trim().toLowerCase();

    let assignedTrainer = "";
    if (rank === "User") {
      assignedTrainer = requestedTrainer || (isTrainerRank(currentUser.rank) ? currentUserEmail : "");

      if (!assignedTrainer) {
        sendJson(res, 400, { message: "A trainer must be assigned for User rank accounts." });
        return;
      }

      const trainerUser = users.find((user) => {
        const userEmail = String(user.email || "").trim().toLowerCase();
        return userEmail === assignedTrainer && normalizeUserRank(user.rank) === "Trainer";
      });

      if (!trainerUser) {
        sendJson(res, 400, { message: "Assigned trainer must be a valid Trainer account." });
        return;
      }
    }

    const { salt, passwordHash } = hashPassword(password);
    const timestamp = new Date().toISOString();

    users.push({
      id: createRandomId(),
      email,
      displayName,
      rank,
      trainer: assignedTrainer,
      salt,
      passwordHash,
      createdAt: timestamp,
      updatedAt: timestamp
    });

    writeUsers(users);

    appendSiteLog({
      action: "Created user",
      actorEmail: currentUser.email,
      targetType: "User",
      targetName: email,
      details: `Assigned rank: ${rank}; trainer: ${assignedTrainer || "None"}`
    });

    sendJson(res, 201, { message: "User created successfully." });
  });
}

function processDeleteAdminUser(req, res) {
  const currentUser = requireAuthenticatedUser(req, res);
  if (!currentUser) {
    return;
  }

  if (!isAdminRank(currentUser.rank)) {
    sendJson(res, 403, { message: "Only Admin users can delete accounts." });
    return;
  }

  readRequestBody(req, (error, body) => {
    if (error) {
      sendJson(res, 400, { message: "Invalid JSON payload." });
      return;
    }

    const email = String(body?.email || "").trim().toLowerCase();
    const currentEmail = String(currentUser.email || "").trim().toLowerCase();

    if (!email) {
      sendJson(res, 400, { message: "Email is required." });
      return;
    }

    if (email === currentEmail) {
      sendJson(res, 400, { message: "You cannot delete your own account." });
      return;
    }

    const users = readUsers();
    const nextUsers = users.filter((user) => String(user.email || "").trim().toLowerCase() !== email);

    if (nextUsers.length === users.length) {
      sendJson(res, 404, { message: "User not found." });
      return;
    }

    writeUsers(nextUsers);

    appendSiteLog({
      action: "Deleted user",
      actorEmail: currentUser.email,
      targetType: "User",
      targetName: email,
      details: "User removed from the system."
    });

    sendJson(res, 200, { message: "User deleted successfully." });
  });
}

function processGetLogs(req, res) {
  const currentUser = requireAuthenticatedUser(req, res);
  if (!currentUser) {
    return;
  }

  if (!hasLogsAccess(currentUser.rank)) {
    sendJson(res, 403, { message: "Forbidden." });
    return;
  }

  sendJson(res, 200, {
    logs: readSiteLogs()
  });
}

function processGetCalorieEntries(req, res, requestUrl) {
  const currentUser = requireAuthenticatedUser(req, res);
  if (!currentUser) {
    return;
  }

  const date = normalizeDateOnly(requestUrl.searchParams.get("date"));
  const email = String(currentUser.email || "").trim().toLowerCase();
  const entries = readCalorieEntries()
    .filter((entry) => String(entry.email || "").trim().toLowerCase() === email && String(entry.date || "") === date)
    .sort((left, right) => {
      const leftTime = Date.parse(left.createdAt || "") || 0;
      const rightTime = Date.parse(right.createdAt || "") || 0;
      return rightTime - leftTime;
    });

  const totalCalories = entries.reduce((sum, entry) => {
    const value = Number(entry.calories);
    return Number.isFinite(value) ? sum + value : sum;
  }, 0);

  sendJson(res, 200, {
    date,
    totalCalories,
    count: entries.length,
    entries
  });
}

function processAddCalorieEntry(req, res) {
  const currentUser = requireAuthenticatedUser(req, res);
  if (!currentUser) {
    return;
  }

  readRequestBody(req, (error, body) => {
    if (error) {
      sendJson(res, 400, { message: "Invalid JSON payload." });
      return;
    }

    const food = String(body?.food || "").trim();
    const notes = String(body?.notes || "").trim();
    const calories = Number(body?.calories);
    const date = normalizeDateOnly(body?.date);

    if (!food) {
      sendJson(res, 400, { message: "Food name is required." });
      return;
    }

    if (!Number.isFinite(calories) || calories <= 0) {
      sendJson(res, 400, { message: "Calories must be a positive number." });
      return;
    }

    const entry = {
      id: createRandomId(),
      email: String(currentUser.email || "").trim().toLowerCase(),
      date,
      food,
      notes,
      calories: Math.round(calories),
      createdAt: new Date().toISOString()
    };

    const entries = readCalorieEntries();
    entries.push(entry);
    writeCalorieEntries(entries);

    appendSiteLog({
      action: "Added calorie entry",
      actorEmail: currentUser.email,
      targetType: "Calories",
      targetName: food,
      details: `${entry.calories} calories on ${date}`
    });

    sendJson(res, 201, {
      message: "Calorie entry added.",
      entry
    });
  });
}

function processDeleteCalorieEntry(req, res) {
  const currentUser = requireAuthenticatedUser(req, res);
  if (!currentUser) {
    return;
  }

  readRequestBody(req, (error, body) => {
    if (error) {
      sendJson(res, 400, { message: "Invalid JSON payload." });
      return;
    }

    const id = String(body?.id || "").trim();
    if (!id) {
      sendJson(res, 400, { message: "Entry id is required." });
      return;
    }

    const email = String(currentUser.email || "").trim().toLowerCase();
    const entries = readCalorieEntries();

    const target = entries.find((entry) => String(entry.id || "").trim() === id && String(entry.email || "").trim().toLowerCase() === email);
    if (!target) {
      sendJson(res, 404, { message: "Entry not found." });
      return;
    }

    const nextEntries = entries.filter((entry) => String(entry.id || "").trim() !== id);
    writeCalorieEntries(nextEntries);

    appendSiteLog({
      action: "Deleted calorie entry",
      actorEmail: currentUser.email,
      targetType: "Calories",
      targetName: String(target.food || "").trim(),
      details: `${target.calories || 0} calories on ${target.date || ""}`
    });

    sendJson(res, 200, { message: "Calorie entry deleted." });
  });
}

function processGetTodayCalorieSummary(req, res) {
  const currentUser = requireAuthenticatedUser(req, res);
  if (!currentUser) {
    return;
  }

  const today = new Date().toISOString().slice(0, 10);
  const email = String(currentUser.email || "").trim().toLowerCase();
  const entries = readCalorieEntries().filter((entry) => String(entry.email || "").trim().toLowerCase() === email && String(entry.date || "") === today);

  const totalCalories = entries.reduce((sum, entry) => {
    const value = Number(entry.calories);
    return Number.isFinite(value) ? sum + value : sum;
  }, 0);

  sendJson(res, 200, {
    date: today,
    totalCalories,
    count: entries.length
  });
}

function processGetTrainerClients(req, res) {
  const currentUser = requireAuthenticatedUser(req, res);
  if (!currentUser) {
    return;
  }

  if (!isTrainerRank(currentUser.rank)) {
    sendJson(res, 403, { message: "Only trainer accounts can view clients." });
    return;
  }

  const trainerEmail = String(currentUser.email || "").trim().toLowerCase();
  const users = readUsers();
  const clients = users
    .filter((user) => normalizeUserRank(user.rank) === "User")
    .filter((user) => String(user.trainer || "").trim().toLowerCase() === trainerEmail)
    .map((user) => ({
      id: String(user.id || "").trim(),
      email: String(user.email || "").trim().toLowerCase(),
      displayName: String(user.displayName || "").trim() || toDisplayName(user.email),
      weight: Number.isFinite(Number(user.weight)) ? Number(user.weight) : null,
      height: Number.isFinite(Number(user.height)) ? Number(user.height) : null,
      dailyCalories: Number.isFinite(Number(user.dailyCalories)) ? Number(user.dailyCalories) : null,
      trainer: String(user.trainer || "").trim().toLowerCase(),
      createdAt: user.createdAt || null,
      updatedAt: user.updatedAt || null
    }))
    .sort((left, right) => left.displayName.localeCompare(right.displayName));

  sendJson(res, 200, {
    trainer: trainerEmail,
    clients
  });
}

function processCreateTrainerClient(req, res) {
  const currentUser = requireAuthenticatedUser(req, res);
  if (!currentUser) {
    return;
  }

  if (!isTrainerRank(currentUser.rank)) {
    sendJson(res, 403, { message: "Only trainer accounts can add clients." });
    return;
  }

  readRequestBody(req, (error, body) => {
    if (error) {
      sendJson(res, 400, { message: "Invalid JSON payload." });
      return;
    }

    const displayName = String(body?.displayName || "").trim();
    const email = String(body?.email || "").trim().toLowerCase();
    const weight = Number(body?.weight);
    const height = Number(body?.height);
    const dailyCalories = Number(body?.dailyCalories);

    if (!displayName || !email) {
      sendJson(res, 400, { message: "Full name and email are required." });
      return;
    }

    if (!Number.isFinite(weight) || weight <= 0) {
      sendJson(res, 400, { message: "Weight must be a positive number." });
      return;
    }

    if (!Number.isFinite(height) || height <= 0) {
      sendJson(res, 400, { message: "Height must be a positive number." });
      return;
    }

    if (!Number.isFinite(dailyCalories) || dailyCalories <= 0) {
      sendJson(res, 400, { message: "Daily calories must be a positive number." });
      return;
    }

    const users = readUsers();
    const alreadyExists = users.some((user) => String(user.email || "").trim().toLowerCase() === email);
    if (alreadyExists) {
      sendJson(res, 409, { message: "A user with this email already exists." });
      return;
    }

    const temporaryPassword = "aaaaaa";
    const { salt, passwordHash } = hashPassword(temporaryPassword);
    const trainerEmail = String(currentUser.email || "").trim().toLowerCase();
    const timestamp = new Date().toISOString();

    users.push({
      id: createRandomId(),
      email,
      displayName,
      rank: "User",
      trainer: trainerEmail,
      weight: Number(weight.toFixed(2)),
      height: Number(height.toFixed(2)),
      dailyCalories: Math.round(dailyCalories),
      salt,
      passwordHash,
      createdAt: timestamp,
      updatedAt: timestamp
    });

    writeUsers(users);

    appendSiteLog({
      action: "Created client",
      actorEmail: trainerEmail,
      targetType: "User",
      targetName: email,
      details: `Trainer created client with profile metrics.`
    });

    sendJson(res, 201, {
      message: "Client created successfully.",
      temporaryPassword
    });
  });
}

function processDeleteTrainerClient(req, res) {
  const currentUser = requireAuthenticatedUser(req, res);
  if (!currentUser) {
    return;
  }

  if (!isTrainerRank(currentUser.rank)) {
    sendJson(res, 403, { message: "Only trainer accounts can remove clients." });
    return;
  }

  readRequestBody(req, (error, body) => {
    if (error) {
      sendJson(res, 400, { message: "Invalid JSON payload." });
      return;
    }

    const clientId = String(body?.id || "").trim();
    const clientEmail = String(body?.email || "").trim().toLowerCase();
    if (!clientId && !clientEmail) {
      sendJson(res, 400, { message: "Client id or email is required." });
      return;
    }

    const trainerEmail = String(currentUser.email || "").trim().toLowerCase();
    const users = readUsers();
    const targetClient = users.find((user) => {
      const userId = String(user.id || "").trim();
      const userEmail = String(user.email || "").trim().toLowerCase();
      const idMatch = clientId ? userId === clientId : false;
      const emailMatch = clientEmail ? userEmail === clientEmail : false;
      return idMatch || emailMatch;
    });

    if (!targetClient || normalizeUserRank(targetClient.rank) !== "User") {
      sendJson(res, 404, { message: "Client not found." });
      return;
    }

    if (String(targetClient.trainer || "").trim().toLowerCase() !== trainerEmail) {
      sendJson(res, 403, { message: "This client is not assigned to you." });
      return;
    }

    const targetClientId = String(targetClient.id || "").trim();
    const targetClientEmail = String(targetClient.email || "").trim().toLowerCase();

    const nextUsers = users.filter((user) => {
      const userId = String(user.id || "").trim();
      const userEmail = String(user.email || "").trim().toLowerCase();
      if (targetClientId && userId === targetClientId) {
        return false;
      }

      return userEmail !== targetClientEmail;
    });
    writeUsers(nextUsers);

    const entries = readCalorieEntries();
    const nextEntries = entries.filter((entry) => String(entry.email || "").trim().toLowerCase() !== targetClientEmail);
    if (nextEntries.length !== entries.length) {
      writeCalorieEntries(nextEntries);
    }

    appendSiteLog({
      action: "Deleted client",
      actorEmail: trainerEmail,
      targetType: "User",
      targetName: targetClientEmail,
      details: "Trainer removed client account and tracked meal history."
    });

    sendJson(res, 200, { message: "Client removed successfully." });
  });
}

function processChangeTrainerClientPassword(req, res) {
  const currentUser = requireAuthenticatedUser(req, res);
  if (!currentUser) {
    return;
  }

  if (!isTrainerRank(currentUser.rank)) {
    sendJson(res, 403, { message: "Only trainer accounts can change client passwords." });
    return;
  }

  readRequestBody(req, (error, body) => {
    if (error) {
      sendJson(res, 400, { message: "Invalid JSON payload." });
      return;
    }

    const clientEmail = String(body?.email || "").trim().toLowerCase();
    const newPassword = String(body?.newPassword || "");

    if (!clientEmail || !newPassword) {
      sendJson(res, 400, { message: "Client email and new password are required." });
      return;
    }

    if (newPassword.length < MIN_PASSWORD_LENGTH) {
      sendJson(res, 400, { message: "New password must be at least 6 characters." });
      return;
    }

    const trainerEmail = String(currentUser.email || "").trim().toLowerCase();
    const users = readUsers();
    const targetClient = users.find((user) => {
      const userEmail = String(user.email || "").trim().toLowerCase();
      return userEmail === clientEmail;
    });

    if (!targetClient || normalizeUserRank(targetClient.rank) !== "User") {
      sendJson(res, 404, { message: "Client not found." });
      return;
    }

    if (String(targetClient.trainer || "").trim().toLowerCase() !== trainerEmail) {
      sendJson(res, 403, { message: "This client is not assigned to you." });
      return;
    }

    const targetClientIndex = users.findIndex((user) => {
      const userEmail = String(user.email || "").trim().toLowerCase();
      return userEmail === clientEmail;
    });

    if (targetClientIndex === -1) {
      sendJson(res, 404, { message: "Client not found." });
      return;
    }

    const { salt, passwordHash } = hashPassword(newPassword);
    users[targetClientIndex] = {
      ...targetClient,
      salt,
      passwordHash,
      updatedAt: new Date().toISOString()
    };
    writeUsers(users);

    appendSiteLog({
      action: "Changed client password",
      actorEmail: trainerEmail,
      targetType: "User",
      targetName: clientEmail,
      details: "Trainer reset client password."
    });

    sendJson(res, 200, { message: "Client password changed successfully." });
  });
}

function processGetTrainerClientProfile(req, res, requestUrl) {
  const currentUser = requireAuthenticatedUser(req, res);
  if (!currentUser) {
    return;
  }

  if (!isTrainerRank(currentUser.rank)) {
    sendJson(res, 403, { message: "Only trainer accounts can view client profiles." });
    return;
  }

  const targetEmail = String(requestUrl.searchParams.get("email") || "").trim().toLowerCase();

  if (!targetEmail) {
    sendJson(res, 400, { message: "Client email is required." });
    return;
  }

  const trainerEmail = String(currentUser.email || "").trim().toLowerCase();
  const users = readUsers();
  const targetUser = users.find((user) => String(user.email || "").trim().toLowerCase() === targetEmail);

  if (!targetUser || normalizeUserRank(targetUser.rank) !== "User") {
    sendJson(res, 404, { message: "Client not found." });
    return;
  }

  if (String(targetUser.trainer || "").trim().toLowerCase() !== trainerEmail) {
    sendJson(res, 403, { message: "This client is not assigned to you." });
    return;
  }

  const trainerUser = users.find((user) => String(user.email || "").trim().toLowerCase() === trainerEmail);
  const trainerName = trainerUser
    ? (String(trainerUser.displayName || "").trim() || toDisplayName(trainerUser.email))
    : toDisplayName(trainerEmail);

  const meals = readCalorieEntries()
    .filter((entry) => String(entry.email || "").trim().toLowerCase() === targetEmail)
    .map((entry) => ({
      id: String(entry.id || "").trim(),
      food: String(entry.food || "").trim() || "Meal",
      notes: String(entry.notes || "").trim(),
      calories: Number.isFinite(Number(entry.calories)) ? Number(entry.calories) : 0,
      date: normalizeDateOnly(entry.date),
      createdAt: entry.createdAt || null
    }))
    .sort((left, right) => {
      const leftTime = Date.parse(left.createdAt || "") || 0;
      const rightTime = Date.parse(right.createdAt || "") || 0;
      return rightTime - leftTime;
    });

  const totalTrackedCalories = meals.reduce((sum, meal) => sum + (Number(meal.calories) || 0), 0);

  sendJson(res, 200, {
    email: String(targetUser.email || "").trim().toLowerCase(),
    displayName: String(targetUser.displayName || "").trim() || toDisplayName(targetUser.email),
    trainer: String(targetUser.trainer || "").trim().toLowerCase(),
    trainerName,
    weight: Number.isFinite(Number(targetUser.weight)) ? Number(targetUser.weight) : null,
    height: Number.isFinite(Number(targetUser.height)) ? Number(targetUser.height) : null,
    dailyCalories: Number.isFinite(Number(targetUser.dailyCalories)) ? Number(targetUser.dailyCalories) : null,
    createdAt: targetUser.createdAt || null,
    updatedAt: targetUser.updatedAt || null,
    mealCount: meals.length,
    totalTrackedCalories,
    meals
  });
}

function processGetOwnProfileDetails(req, res) {
  const currentUser = requireAuthenticatedUser(req, res);
  if (!currentUser) {
    return;
  }

  const users = readUsers();
  const currentEmail = String(currentUser.email || "").trim().toLowerCase();
  const trainerEmail = String(currentUser.trainer || "").trim().toLowerCase();
  const trainerUser = trainerEmail
    ? users.find((user) => String(user.email || "").trim().toLowerCase() === trainerEmail)
    : null;
  const trainerName = trainerUser
    ? (String(trainerUser.displayName || "").trim() || toDisplayName(trainerUser.email))
    : "";

  const meals = readCalorieEntries()
    .filter((entry) => String(entry.email || "").trim().toLowerCase() === currentEmail)
    .map((entry) => ({
      id: String(entry.id || "").trim(),
      food: String(entry.food || "").trim() || "Meal",
      notes: String(entry.notes || "").trim(),
      calories: Number.isFinite(Number(entry.calories)) ? Number(entry.calories) : 0,
      date: normalizeDateOnly(entry.date),
      createdAt: entry.createdAt || null
    }))
    .sort((left, right) => {
      const leftTime = Date.parse(left.createdAt || "") || 0;
      const rightTime = Date.parse(right.createdAt || "") || 0;
      return rightTime - leftTime;
    });

  const totalTrackedCalories = meals.reduce((sum, meal) => sum + (Number(meal.calories) || 0), 0);

  sendJson(res, 200, {
    email: currentEmail,
    displayName: String(currentUser.displayName || "").trim() || toDisplayName(currentUser.email),
    rank: normalizeUserRank(currentUser.rank),
    trainer: trainerEmail,
    trainerName,
    weight: Number.isFinite(Number(currentUser.weight)) ? Number(currentUser.weight) : null,
    height: Number.isFinite(Number(currentUser.height)) ? Number(currentUser.height) : null,
    dailyCalories: Number.isFinite(Number(currentUser.dailyCalories)) ? Number(currentUser.dailyCalories) : null,
    createdAt: currentUser.createdAt || null,
    updatedAt: currentUser.updatedAt || null,
    mealCount: meals.length,
    totalTrackedCalories,
    meals
  });
}

function ensureCalorieFileExists() {
  if (!fs.existsSync(CALORIES_DATA_FILE)) {
    safeWriteJson(CALORIES_DATA_FILE, []);
  }
}

const server = http.createServer((req, res) => {
  setCommonSecurityHeaders(res);
  cleanupExpiredState();

  const requestUrl = new URL(req.url, `http://${req.headers.host || "localhost"}`);

  if (req.method === "GET" && (requestUrl.pathname === "/" || requestUrl.pathname === "/index.html")) {
    sendFile(res, INDEX_FILE);
    return;
  }

  if (req.method === "GET" && (requestUrl.pathname === "/home" || requestUrl.pathname === "/home.html")) {
    handleGetHome(req, res);
    return;
  }

  if (req.method === "GET" && (requestUrl.pathname === "/admin" || requestUrl.pathname === "/admin.html")) {
    handleGetAdmin(req, res);
    return;
  }

  if (req.method === "GET" && (requestUrl.pathname === "/logs" || requestUrl.pathname === "/logs.html")) {
    handleGetLogsPage(req, res);
    return;
  }

  if (req.method === "GET" && (requestUrl.pathname === "/account-settings" || requestUrl.pathname === "/account-settings.html")) {
    handleGetAccountSettings(req, res);
    return;
  }

  if (req.method === "GET" && (requestUrl.pathname === "/calories" || requestUrl.pathname === "/calories.html")) {
    handleGetCaloriesPage(req, res);
    return;
  }

  if (req.method === "GET" && (requestUrl.pathname === "/clients" || requestUrl.pathname === "/clients.html")) {
    handleGetClientsPage(req, res);
    return;
  }

  if (req.method === "GET" && (requestUrl.pathname === "/client-profile" || requestUrl.pathname === "/client-profile.html")) {
    handleGetClientProfilePage(req, res);
    return;
  }

  if (req.method === "GET" && (requestUrl.pathname === "/profile" || requestUrl.pathname === "/profile.html")) {
    handleGetProfilePage(req, res);
    return;
  }

  if (req.method === "GET" && requestUrl.pathname === "/social-theme.css") {
    sendFile(res, SOCIAL_THEME_FILE, "text/css; charset=utf-8");
    return;
  }

  if (req.method === "POST" && requestUrl.pathname === "/api/login") {
    processLogin(req, res);
    return;
  }

  if (req.method === "POST" && requestUrl.pathname === "/api/logout") {
    processLogout(req, res);
    return;
  }

  if (req.method === "GET" && requestUrl.pathname === "/api/profile") {
    processGetProfile(req, res);
    return;
  }

  if (req.method === "GET" && requestUrl.pathname === "/api/account-settings-profile") {
    processGetAccountSettingsProfile(req, res, requestUrl);
    return;
  }

  if (req.method === "GET" && requestUrl.pathname === "/api/profile/details") {
    processGetOwnProfileDetails(req, res);
    return;
  }

  if (req.method === "POST" && requestUrl.pathname === "/api/change-password") {
    processChangePassword(req, res);
    return;
  }

  if (req.method === "GET" && requestUrl.pathname === "/api/admin/users") {
    processGetAdminUsers(req, res);
    return;
  }

  if (req.method === "GET" && requestUrl.pathname === "/api/admin/trainers") {
    processGetAdminTrainers(req, res, requestUrl);
    return;
  }

  if (req.method === "POST" && requestUrl.pathname === "/api/admin/users") {
    processCreateAdminUser(req, res);
    return;
  }

  if (req.method === "POST" && requestUrl.pathname === "/api/admin/users/delete") {
    processDeleteAdminUser(req, res);
    return;
  }

  if (req.method === "GET" && requestUrl.pathname === "/api/logs") {
    processGetLogs(req, res);
    return;
  }

  if (req.method === "GET" && requestUrl.pathname === "/api/calories/entries") {
    processGetCalorieEntries(req, res, requestUrl);
    return;
  }

  if (req.method === "POST" && requestUrl.pathname === "/api/calories/entries") {
    processAddCalorieEntry(req, res);
    return;
  }

  if (req.method === "POST" && requestUrl.pathname === "/api/calories/entries/delete") {
    processDeleteCalorieEntry(req, res);
    return;
  }

  if (req.method === "GET" && requestUrl.pathname === "/api/calories/summary/today") {
    processGetTodayCalorieSummary(req, res);
    return;
  }

  if (req.method === "GET" && requestUrl.pathname === "/api/trainer/clients") {
    processGetTrainerClients(req, res);
    return;
  }

  if (req.method === "POST" && requestUrl.pathname === "/api/trainer/clients") {
    processCreateTrainerClient(req, res);
    return;
  }

  if (req.method === "POST" && requestUrl.pathname === "/api/trainer/clients/delete") {
    processDeleteTrainerClient(req, res);
    return;
  }

  if (req.method === "POST" && requestUrl.pathname === "/api/trainer/client/change-password") {
    processChangeTrainerClientPassword(req, res);
    return;
  }

  if (req.method === "GET" && requestUrl.pathname === "/api/trainer/client-profile") {
    processGetTrainerClientProfile(req, res, requestUrl);
    return;
  }

  sendJson(res, 404, { message: "Not found." });
});

ensureCalorieFileExists();
ensureUsersSchema();
server.listen(PORT, () => {
  console.log(`GL Tracker server running on http://localhost:${PORT}`);
});
