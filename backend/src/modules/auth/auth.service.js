import crypto from "node:crypto";
import jwt from "jsonwebtoken";
import { OAuth2Client } from "google-auth-library";
import Auth from "./user.model.js";
import ApiError from "../../utils/ApiError.js";

const DEFAULT_ACCESS_EXPIRES_IN = "15m";
const DEFAULT_REFRESH_EXPIRES_IN = "30d";
const OAUTH_STATE_TTL_MS = 10 * 60 * 1000;

let googleOAuthClientCache = null;
let googleOAuthConfigSignature = "";
let overrideGoogleIdTokenVerifier = null;
let overrideGoogleCodeExchanger = null;

/**
 * Normalizes a Mongoose document, user payload, or ID into a string ID.
 */
function getUserId(userOrId) {
  if (!userOrId) {
    throw new ApiError(400, "User identifier is required");
  }

  if (typeof userOrId === "object") {
    const resolvedId = userOrId._id ?? userOrId.id;
    if (!resolvedId) {
      throw new ApiError(400, "Valid user identifier is required");
    }
    return resolvedId.toString();
  }

  return String(userOrId);
}

/**
 * Retrieves an environment variable or throws a server configuration error.
 */
function requireEnv(key) {
  const value = process.env[key];
  if (!value || !String(value).trim()) {
    throw new Error(`Missing required environment variable: ${key}`);
  }
  return String(value).trim();
}

/**
 * Parses JWT duration strings (e.g., "15m", "1h", "30d") into milliseconds.
 */
function parseDurationToMs(duration, fallbackMs) {
  if (typeof duration === "number" && Number.isFinite(duration)) {
    return duration * 1000;
  }

  if (typeof duration !== "string") {
    return fallbackMs;
  }

  const trimmed = duration.trim();
  const match = /^(\d+)(ms|s|m|h|d)?$/i.exec(trimmed);
  if (!match) {
    return fallbackMs;
  }

  const amount = Number(match[1]);
  const unit = (match[2] || "s").toLowerCase();

  const multipliers = {
    ms: 1,
    s: 1000,
    m: 60 * 1000,
    h: 60 * 60 * 1000,
    d: 24 * 60 * 60 * 1000,
  };

  return amount * multipliers[unit];
}

function getAccessTokenExpiry() {
  return process.env.JWT_ACCESS_EXPIRES_IN || DEFAULT_ACCESS_EXPIRES_IN;
}

function getRefreshTokenExpiry() {
  return process.env.JWT_REFRESH_EXPIRES_IN || DEFAULT_REFRESH_EXPIRES_IN;
}

/**
 * Computes a deterministic SHA-256 hex digest for storing sensitive tokens safely.
 */
function hashToken(rawToken) {
  return crypto.createHash("sha256").update(String(rawToken)).digest("hex");
}

/**
 * Compares two equal-format strings in constant time when lengths match.
 */
function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") {
    return false;
  }
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Generates a short-lived signed JWT access token.
 */
function generateAccessToken(userOrId) {
  const secret = requireEnv("JWT_ACCESS_SECRET");
  const id = getUserId(userOrId);
  const role = typeof userOrId === "object" && userOrId.role ? userOrId.role : "customer";

  return jwt.sign(
    { id, role, type: "access", iatMs: Date.now() },
    secret,
    {
      expiresIn: getAccessTokenExpiry(),
      jwtid: crypto.randomUUID(),
    },
  );
}

/**
 * Generates a long-lived signed JWT refresh token bound to a session identifier (`jti`).
 */
function generateRefreshToken(userOrId, jti = crypto.randomUUID()) {
  const secret = requireEnv("JWT_REFRESH_SECRET");
  const id = getUserId(userOrId);

  return jwt.sign(
    { id, type: "refresh", iatMs: Date.now() },
    secret,
    {
      expiresIn: getRefreshTokenExpiry(),
      jwtid: jti,
    },
  );
}

/**
 * Verifies a JWT access token and ensures token type isolation.
 */
function verifyAccessToken(token) {
  const secret = requireEnv("JWT_ACCESS_SECRET");
  const decoded = jwt.verify(token, secret);
  if (decoded.type && decoded.type !== "access") {
    const err = new Error("Invalid access token type");
    err.name = "JsonWebTokenError";
    throw err;
  }
  return decoded;
}

/**
 * Verifies a JWT refresh token and ensures token type isolation.
 */
function verifyRefreshToken(token) {
  const secret = requireEnv("JWT_REFRESH_SECRET");
  const decoded = jwt.verify(token, secret);
  if (decoded.type && decoded.type !== "refresh") {
    const err = new Error("Invalid refresh token type");
    err.name = "JsonWebTokenError";
    throw err;
  }
  return decoded;
}

/**
 * Builds consistent HTTP-only cookie attributes matched across set and clear calls.
 */
function getBaseCookieOptions() {
  const isProduction = process.env.NODE_ENV === "production";
  const sameSite =
    process.env.COOKIE_SAME_SITE || (isProduction ? "none" : "lax");

  return {
    httpOnly: true,
    secure: isProduction || sameSite === "none",
    sameSite,
    path: "/",
  };
}

function setAuthCookies(res, accessToken, refreshToken) {
  const base = getBaseCookieOptions();
  const accessMaxAge = parseDurationToMs(getAccessTokenExpiry(), 15 * 60 * 1000);
  const refreshMaxAge = parseDurationToMs(
    getRefreshTokenExpiry(),
    30 * 24 * 60 * 60 * 1000,
  );

  res.cookie("accessToken", accessToken, { ...base, maxAge: accessMaxAge });
  res.cookie("refreshToken", refreshToken, { ...base, maxAge: refreshMaxAge });
}

function clearAuthCookies(res) {
  const base = getBaseCookieOptions();
  res.clearCookie("accessToken", base);
  res.clearCookie("refreshToken", base);
}

function extractRequestMeta(req) {
  const forwardedFor = req?.headers?.["x-forwarded-for"];
  const ipFromHeader =
    typeof forwardedFor === "string" ? forwardedFor.split(",")[0].trim() : null;

  return {
    userAgent: String(req?.headers?.["user-agent"] || "unknown").slice(0, 256),
    ipAddress: String(ipFromHeader || req?.ip || req?.socket?.remoteAddress || "unknown").slice(
      0,
      64,
    ),
  };
}

/**
 * Creates access + refresh tokens, persists hashed refresh session metadata, and saves user.
 */
async function issueAuthSession(user, req) {
  const jti = crypto.randomUUID();
  const accessToken = generateAccessToken(user);
  const refreshToken = generateRefreshToken(user, jti);
  const refreshTtlMs = parseDurationToMs(
    getRefreshTokenExpiry(),
    30 * 24 * 60 * 60 * 1000,
  );
  const meta = extractRequestMeta(req);

  user.addRefreshSession({
    tokenHash: hashToken(refreshToken),
    jti,
    expiresAt: new Date(Date.now() + refreshTtlMs),
    userAgent: meta.userAgent,
    ipAddress: meta.ipAddress,
    createdAt: new Date(),
  });
  user.lastLoginAt = new Date();

  await user.save();

  return { accessToken, refreshToken };
}

/**
 * Rotates an active refresh token and revokes all user sessions if token reuse is detected.
 */
async function rotateRefreshSession({ rawRefreshToken, req }) {
  if (!rawRefreshToken) {
    throw new ApiError(401, "Refresh token is required");
  }

  let decoded;
  try {
    decoded = verifyRefreshToken(rawRefreshToken);
  } catch (error) {
    if (error.name === "TokenExpiredError") {
      throw new ApiError(401, "Refresh token has expired");
    }
    throw new ApiError(401, "Invalid refresh token");
  }

  const user = await Auth.findById(decoded.id).select(
    "+refreshTokens +passwordChangedAt",
  );

  if (!user) {
    throw new ApiError(401, "Invalid refresh token: user not found");
  }

  if (!user.isActive) {
    throw new ApiError(403, "Account is deactivated");
  }

  if (user.changedPasswordAfter(decoded)) {
    user.refreshTokens = [];
    await user.save();
    throw new ApiError(
      401,
      "Password was recently changed. Please sign in again.",
    );
  }

  const presentedHash = hashToken(rawRefreshToken);
  const sessions = user.refreshTokens || [];
  const matchedSession = sessions.find((session) =>
    safeEqual(session.tokenHash, presentedHash),
  );

  // Valid JWT signature without an active stored session indicates token replay/reuse.
  if (!matchedSession) {
    user.refreshTokens = [];
    await user.save();
    throw new ApiError(
      401,
      "Refresh token reuse detected or session revoked. Please sign in again.",
    );
  }

  if (matchedSession.expiresAt && matchedSession.expiresAt <= new Date()) {
    user.refreshTokens = sessions.filter(
      (session) => !safeEqual(session.tokenHash, presentedHash),
    );
    await user.save();
    throw new ApiError(401, "Refresh token session has expired");
  }

  user.refreshTokens = sessions.filter(
    (session) => !safeEqual(session.tokenHash, presentedHash),
  );

  const tokens = await issueAuthSession(user, req);
  return { user, ...tokens };
}

/**
 * Revokes a single refresh session (by raw refresh token) or all sessions.
 */
async function revokeUserSessions({ userId, rawRefreshToken = null, revokeAll = false }) {
  const user = await Auth.findById(userId).select("+refreshTokens");
  if (!user) {
    return;
  }

  if (revokeAll || !rawRefreshToken) {
    user.refreshTokens = [];
  } else {
    const targetHash = hashToken(rawRefreshToken);
    user.refreshTokens = (user.refreshTokens || []).filter(
      (session) => !safeEqual(session.tokenHash, targetHash),
    );
  }

  await user.save();
}

/**
 * Resolves configured Google OAuth credentials and client instance.
 */
function getGoogleConfig() {
  const rawClientIds = process.env.GOOGLE_CLIENT_IDS || process.env.GOOGLE_CLIENT_ID || "";
  const clientIds = rawClientIds
    .split(",")
    .map((id) => id.trim())
    .filter(Boolean);

  if (clientIds.length === 0) {
    throw new ApiError(
      503,
      "Google authentication is not configured on the server",
    );
  }

  return {
    clientIds,
    primaryClientId: clientIds[0],
    clientSecret: process.env.GOOGLE_CLIENT_SECRET?.trim() || "",
    callbackUrl: process.env.GOOGLE_CALLBACK_URL?.trim() || "",
  };
}

function getGoogleOAuthClient() {
  const { primaryClientId, clientSecret, callbackUrl } = getGoogleConfig();
  const signature = `${primaryClientId}|${clientSecret}|${callbackUrl}`;

  if (!googleOAuthClientCache || googleOAuthConfigSignature !== signature) {
    googleOAuthClientCache = new OAuth2Client(
      primaryClientId,
      clientSecret || undefined,
      callbackUrl || undefined,
    );
    googleOAuthConfigSignature = signature;
  }

  return googleOAuthClientCache;
}

/**
 * Builds the Google OAuth 2.0 authorization URL and signed CSRF state value.
 */
function createGoogleAuthorizationRedirect(req) {
  const { clientSecret, callbackUrl } = getGoogleConfig();
  if (!clientSecret) {
    throw new ApiError(
      503,
      "Google OAuth redirect flow requires GOOGLE_CLIENT_SECRET",
    );
  }

  const effectiveCallbackUrl =
    callbackUrl ||
    `${req.protocol}://${req.get("host")}/api/v1/auth/google/callback`;

  const oauthClient = getGoogleOAuthClient();
  const state = crypto.randomBytes(24).toString("hex");

  const authUrl = oauthClient.generateAuthUrl({
    access_type: "offline",
    prompt: "select_account",
    scope: ["openid", "email", "profile"],
    redirect_uri: effectiveCallbackUrl,
    state,
  });

  return { authUrl, state, oauthStateCookieOptions: { ...getBaseCookieOptions(), maxAge: OAUTH_STATE_TTL_MS } };
}

/**
 * Validates and normalizes claims extracted from a Google ID token payload.
 */
function normalizeGooglePayload(payload) {
  if (!payload || !payload.sub || !payload.email) {
    throw new ApiError(401, "Invalid Google account payload");
  }

  if (!payload.email_verified) {
    throw new ApiError(
      403,
      "Google account email address is not verified",
    );
  }

  return {
    googleId: payload.sub,
    email: String(payload.email).toLowerCase().trim(),
    fullname:
      String(payload.name || payload.email.split("@")[0] || "NexCart User")
        .trim()
        .slice(0, 100),
    avatar: payload.picture ? String(payload.picture).trim() : "",
  };
}

/**
 * Verifies a Google Sign-In ID token (`credential`) cryptographically against Google JWKS.
 */
async function verifyGoogleIdToken(idToken) {
  if (overrideGoogleIdTokenVerifier) {
    const mockedPayload = await overrideGoogleIdTokenVerifier(idToken);
    return normalizeGooglePayload(mockedPayload);
  }

  const { clientIds } = getGoogleConfig();
  const client = getGoogleOAuthClient();

  let ticket;
  try {
    ticket = await client.verifyIdToken({
      idToken,
      audience: clientIds,
    });
  } catch (error) {
    throw new ApiError(
      401,
      `Google token verification failed: ${error.message}`,
    );
  }

  return normalizeGooglePayload(ticket.getPayload());
}

/**
 * Exchanges a Google OAuth2 authorization code for tokens and verifies the resulting ID token.
 */
async function exchangeGoogleCodeForProfile(code, req) {
  if (overrideGoogleCodeExchanger) {
    const mockedProfile = await overrideGoogleCodeExchanger(code);
    return normalizeGooglePayload(mockedProfile);
  }

  const { clientSecret, callbackUrl } = getGoogleConfig();
  if (!clientSecret) {
    throw new ApiError(
      503,
      "Google OAuth callback requires GOOGLE_CLIENT_SECRET",
    );
  }

  const effectiveCallbackUrl =
    callbackUrl ||
    `${req.protocol}://${req.get("host")}/api/v1/auth/google/callback`;

  const client = getGoogleOAuthClient();

  let tokenResponse;
  try {
    tokenResponse = await client.getToken({
      code,
      redirect_uri: effectiveCallbackUrl,
    });
  } catch (error) {
    throw new ApiError(
      401,
      `Failed to exchange Google authorization code: ${error.message}`,
    );
  }

  const idToken = tokenResponse?.tokens?.id_token;
  if (!idToken) {
    throw new ApiError(401, "Google did not return an ID token");
  }

  return verifyGoogleIdToken(idToken);
}

/**
 * Finds an existing account by Google ID or verified email, linking providers safely, or creates one.
 */
async function findOrCreateGoogleUser(googleProfile) {
  let user = await Auth.findOne({
    $or: [{ googleId: googleProfile.googleId }, { email: googleProfile.email }],
  }).select("+googleId +refreshTokens");

  if (user) {
    if (!user.isActive) {
      throw new ApiError(403, "Account is deactivated");
    }

    if (user.googleId && user.googleId !== googleProfile.googleId) {
      throw new ApiError(
        409,
        "This email is already linked to a different Google account",
      );
    }

    user.googleId = googleProfile.googleId;
    user.isEmailVerified = true;
    user.emailVerificationToken = undefined;
    user.emailVerificationExpiry = undefined;

    if (!user.avatar && googleProfile.avatar) {
      user.avatar = googleProfile.avatar;
    }

    const providers = new Set(user.authProviders || [user.authProvider || "local"]);
    providers.add("google");
    user.authProviders = [...providers];

    return user;
  }

  user = await Auth.create({
    fullname: googleProfile.fullname,
    email: googleProfile.email,
    googleId: googleProfile.googleId,
    avatar: googleProfile.avatar,
    authProvider: "google",
    authProviders: ["google"],
    isEmailVerified: true,
    isActive: true,
  });

  return user;
}

/**
 * Builds absolute client redirect URLs and email action URLs cleanly.
 */
function buildClientUrl(pathname = "/", queryParams = {}) {
  const baseUrl = process.env.CLIENT_URL?.trim() || "http://localhost:5173";
  const url = new URL(pathname, baseUrl);

  Object.entries(queryParams).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== "") {
      url.searchParams.set(key, String(value));
    }
  });

  return url.toString();
}

function buildEmailVerificationUrl(rawToken, req) {
  if (process.env.EMAIL_VERIFICATION_URL) {
    const customUrl = new URL(process.env.EMAIL_VERIFICATION_URL);
    customUrl.searchParams.set("token", rawToken);
    return customUrl.toString();
  }

  if (process.env.CLIENT_URL) {
    return buildClientUrl("/verify-email", { token: rawToken });
  }

  const origin = req ? `${req.protocol}://${req.get("host")}` : "http://localhost:5000";
  return `${origin}/api/v1/auth/verify-email?token=${encodeURIComponent(rawToken)}`;
}

function buildPasswordResetUrl(rawToken, req) {
  if (process.env.PASSWORD_RESET_URL) {
    const customUrl = new URL(process.env.PASSWORD_RESET_URL);
    customUrl.searchParams.set("token", rawToken);
    return customUrl.toString();
  }

  if (process.env.CLIENT_URL) {
    return buildClientUrl("/reset-password", { token: rawToken });
  }

  const origin = req ? `${req.protocol}://${req.get("host")}` : "http://localhost:5000";
  return `${origin}/api/v1/auth/reset-password?token=${encodeURIComponent(rawToken)}`;
}

/**
 * Allows automated tests to override Google token/code verification without network access.
 */
function setGoogleAuthHooksForTesting({ verifyIdToken, exchangeCode } = {}) {
  overrideGoogleIdTokenVerifier = verifyIdToken || null;
  overrideGoogleCodeExchanger = exchangeCode || null;
}

export {
  getUserId,
  hashToken,
  safeEqual,
  generateAccessToken,
  generateRefreshToken,
  verifyAccessToken,
  verifyRefreshToken,
  getBaseCookieOptions,
  setAuthCookies,
  clearAuthCookies,
  issueAuthSession,
  rotateRefreshSession,
  revokeUserSessions,
  createGoogleAuthorizationRedirect,
  verifyGoogleIdToken,
  exchangeGoogleCodeForProfile,
  findOrCreateGoogleUser,
  buildClientUrl,
  buildEmailVerificationUrl,
  buildPasswordResetUrl,
  setGoogleAuthHooksForTesting,
};
