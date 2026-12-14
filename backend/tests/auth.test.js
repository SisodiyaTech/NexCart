import assert from "node:assert/strict";
import { after, before, beforeEach, describe, it } from "node:test";
import bcrypt from "bcrypt";

process.env.NODE_ENV = "test";
process.env.JWT_ACCESS_SECRET =
  "test_access_secret_key_for_nexcart_production_auth_1234567890";
process.env.JWT_REFRESH_SECRET =
  "test_refresh_secret_key_for_nexcart_production_auth_0987654321";
process.env.JWT_ACCESS_EXPIRES_IN = "15m";
process.env.JWT_REFRESH_EXPIRES_IN = "30d";
process.env.CLIENT_URL = "http://localhost:5173";
process.env.CORS_ORIGINS = "http://localhost:5173";
process.env.GOOGLE_CLIENT_ID = "test-google-client-id.apps.googleusercontent.com";
process.env.GOOGLE_CLIENT_SECRET = "test-google-client-secret";
process.env.GOOGLE_CALLBACK_URL =
  "http://127.0.0.1:5000/api/v1/auth/google/callback";
process.env.DISABLE_RATE_LIMIT = "true";

const { default: Auth } = await import("../src/modules/auth/user.model.js");
const { default: app } = await import("../src/app.js");
const {
  generateAccessToken,
  generateRefreshToken,
  verifyAccessToken,
  verifyRefreshToken,
  setGoogleAuthHooksForTesting,
} = await import("../src/modules/auth/auth.service.js");
const { setMailTransporterForTesting } = await import("../src/utils/mailer.js");

/**
 * Lightweight in-memory Mongoose store mimicking Mongoose query matching & pre-save hashing
 * so full Express 5 routes, middleware, bcrypt, JWT, cookies, and business rules run without external DB.
 */
function createInMemoryAuthStore() {
  const docs = new Map();
  let shouldFailEmailSend = false;
  const sentEmails = [];

  function matchesCondition(doc, query) {
    if (!query || Object.keys(query).length === 0) return true;

    return Object.entries(query).every(([key, value]) => {
      if (key === "$or" && Array.isArray(value)) {
        return value.some((subQuery) => matchesCondition(doc, subQuery));
      }

      const docValue = doc[key];

      if (
        value &&
        typeof value === "object" &&
        !(value instanceof Date) &&
        "$gt" in value
      ) {
        return docValue instanceof Date && docValue > value.$gt;
      }

      if (docValue?.toString && value?.toString && key === "_id") {
        return docValue.toString() === value.toString();
      }

      return docValue === value;
    });
  }

  function attachPersistence(doc) {
    doc.save = async function saveMock() {
      await doc.validate();

      if (doc.isModified("password") && doc.password && !doc.password.startsWith("$2b$")) {
        doc.password = await bcrypt.hash(doc.password, 10);
        if (!doc.isNew) {
          doc.passwordChangedAt = new Date();
        }
      }

      doc.isNew = false;
      doc.$locals = doc.$locals || {};
      doc.unmarkModified?.();
      docs.set(doc._id.toString(), doc);
      return doc;
    };
    return doc;
  }

  function makeQueryResult(doc) {
    const promise = Promise.resolve(doc);
    return {
      select() {
        return makeQueryResult(doc);
      },
      then(onFulfilled, onRejected) {
        return promise.then(onFulfilled, onRejected);
      },
      catch(onRejected) {
        return promise.catch(onRejected);
      },
    };
  }

  Auth.findOne = function findOneMock(query) {
    const found = [...docs.values()].find((doc) => matchesCondition(doc, query)) || null;
    return makeQueryResult(found);
  };

  Auth.findById = function findByIdMock(id) {
    const found = id ? docs.get(id.toString()) || null : null;
    return makeQueryResult(found);
  };

  Auth.create = async function createMock(payload) {
    const doc = attachPersistence(new Auth(payload));
    await doc.save();
    return doc;
  };

  Auth.deleteOne = async function deleteOneMock(query) {
    for (const [id, doc] of docs.entries()) {
      if (matchesCondition(doc, query)) {
        docs.delete(id);
        return { deletedCount: 1 };
      }
    }
    return { deletedCount: 0 };
  };

  const originalProtoSave = Auth.prototype.save;
  Auth.prototype.save = async function patchedProtoSave() {
    attachPersistence(this);
    return this.save();
  };

  setMailTransporterForTesting({
    async sendMail(mailOptions) {
      if (shouldFailEmailSend) {
        throw new Error("SMTP connection refused");
      }
      sentEmails.push(mailOptions);
      return { messageId: `mock-${sentEmails.length}` };
    },
  });

  return {
    docs,
    sentEmails,
    setShouldFailEmailSend(value) {
      shouldFailEmailSend = value;
    },
    reset() {
      docs.clear();
      sentEmails.length = 0;
      shouldFailEmailSend = false;
    },
    restore() {
      Auth.prototype.save = originalProtoSave;
    },
  };
}

function extractTokenFromEmail(mailOptions) {
  const match = /[?&]token=([a-f0-9]+)/i.exec(mailOptions?.text || "");
  return match ? match[1] : null;
}

function parseSetCookies(response) {
  const rawCookies = response.headers.getSetCookie?.() || [];
  const jar = new Map();
  for (const cookieStr of rawCookies) {
    const [pair] = cookieStr.split(";");
    const eqIndex = pair.indexOf("=");
    if (eqIndex > 0) {
      const name = pair.slice(0, eqIndex).trim();
      const value = pair.slice(eqIndex + 1).trim();
      if (value) {
        jar.set(name, value);
      } else {
        jar.delete(name);
      }
    }
  }
  return { rawCookies, jar };
}

function cookieHeader(jar) {
  return [...jar.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
}

describe("NexCart Production Auth Service", () => {
  let server;
  let baseUrl;
  let store;

  before(async () => {
    store = createInMemoryAuthStore();
    await new Promise((resolve) => {
      server = app.listen(0, "127.0.0.1", resolve);
    });
    const addr = server.address();
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  beforeEach(() => {
    store.reset();
    setGoogleAuthHooksForTesting();
  });

  after(async () => {
    store.restore();
    setMailTransporterForTesting(null);
    setGoogleAuthHooksForTesting();
    await new Promise((resolve) => server.close(resolve));
  });

  it("exposes health check and 404 handler cleanly", async () => {
    const healthRes = await fetch(`${baseUrl}/api/v1/health`);
    assert.equal(healthRes.status, 200);
    const healthBody = await healthRes.json();
    assert.equal(healthBody.success, true);

    const notFoundRes = await fetch(`${baseUrl}/api/v1/does-not-exist`);
    assert.equal(notFoundRes.status, 404);
    const notFoundBody = await notFoundRes.json();
    assert.equal(notFoundBody.success, false);
    assert.match(notFoundBody.message, /Route not found/i);
  });

  it("enforces JWT token type isolation between access and refresh tokens", () => {
    const accessToken = generateAccessToken({
      _id: "507f1f77bcf86cd799439011",
      role: "customer",
    });
    const refreshToken = generateRefreshToken("507f1f77bcf86cd799439011");

    const decodedAccess = verifyAccessToken(accessToken);
    assert.equal(decodedAccess.id, "507f1f77bcf86cd799439011");

    assert.throws(
      () => verifyAccessToken(refreshToken),
      /invalid signature|Invalid access token/i,
    );
    assert.throws(
      () => verifyRefreshToken(accessToken),
      /invalid signature|Invalid refresh token/i,
    );
  });

  it("validates Zod input schemas and blocks weak passwords on registration", async () => {
    const res = await fetch(`${baseUrl}/api/v1/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        fullname: "A",
        email: "not-an-email",
        password: "weak",
      }),
    });

    assert.equal(res.status, 400);
    const body = await res.json();
    assert.equal(body.success, false);
    assert.ok(Array.isArray(body.errors) && body.errors.length >= 2);
  });

  it("rolls back newly created unverified user if Nodemailer fails during registration", async () => {
    store.setShouldFailEmailSend(true);

    const res = await fetch(`${baseUrl}/api/v1/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        fullname: "Rollback User",
        email: "rollback@example.com",
        password: "Password@123",
      }),
    });

    assert.equal(res.status, 502);
    assert.equal(store.docs.size, 0);

    store.setShouldFailEmailSend(false);
    const retryRes = await fetch(`${baseUrl}/api/v1/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        fullname: "Rollback User",
        email: "rollback@example.com",
        password: "Password@123",
      }),
    });
    assert.equal(retryRes.status, 201);
  });

  it("completes full register -> email verify -> login -> /me -> refresh rotation -> reuse detection -> logout flow", async () => {
    // 1. Register
    const registerRes = await fetch(`${baseUrl}/api/v1/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        fullname: "Alice <script>Shopper</script>",
        email: "Alice@Example.com",
        password: "StrongPass@123",
      }),
    });
    assert.equal(registerRes.status, 201);
    const registerBody = await registerRes.json();
    assert.equal(registerBody.data.user.email, "alice@example.com");
    assert.equal(registerBody.data.user.isEmailVerified, false);
    assert.equal(registerBody.data.user.password, undefined);
    assert.equal(registerBody.data.accessToken, undefined);

    // Ensure HTML escaping protected email template
    assert.equal(store.sentEmails.length, 1);
    assert.ok(store.sentEmails[0].html.includes("&lt;script&gt;"));
    assert.ok(!store.sentEmails[0].html.includes("<script>Shopper"));

    // 2. Unverified user cannot log in
    const unverifiedLoginRes = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "alice@example.com",
        password: "StrongPass@123",
      }),
    });
    assert.equal(unverifiedLoginRes.status, 403);

    // 3. Verify email via GET query link
    const rawVerifyToken = extractTokenFromEmail(store.sentEmails[0]);
    assert.ok(rawVerifyToken);

    const verifyRes = await fetch(
      `${baseUrl}/api/v1/auth/verify-email?token=${rawVerifyToken}`,
    );
    assert.equal(verifyRes.status, 200);
    const verifyBody = await verifyRes.json();
    assert.equal(verifyBody.data.user.isEmailVerified, true);
    assert.ok(verifyBody.data.accessToken);
    assert.ok(verifyBody.data.refreshToken);

    const { rawCookies: verifyCookies } = parseSetCookies(verifyRes);
    assert.ok(verifyCookies.some((c) => c.startsWith("accessToken=") && c.includes("HttpOnly")));
    assert.ok(verifyCookies.some((c) => c.startsWith("refreshToken=") && c.includes("HttpOnly")));

    // 4. Token cannot be verified twice
    const replayVerifyRes = await fetch(
      `${baseUrl}/api/v1/auth/verify-email`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: rawVerifyToken }),
      },
    );
    assert.equal(replayVerifyRes.status, 400);

    // 5. Login succeeds with cookies & Bearer token
    const loginRes = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "alice@example.com",
        password: "StrongPass@123",
      }),
    });
    assert.equal(loginRes.status, 200);
    const loginBody = await loginRes.json();
    const { jar: loginCookies } = parseSetCookies(loginRes);
    const firstAccessToken = loginBody.data.accessToken;
    const firstRefreshToken = loginBody.data.refreshToken;

    // 6. Access /me via Bearer and Cookie
    const meRes = await fetch(`${baseUrl}/api/v1/auth/me`, {
      headers: { Authorization: `Bearer ${firstAccessToken}` },
    });
    assert.equal(meRes.status, 200);
    const meBody = await meRes.json();
    assert.equal(meBody.data.user.email, "alice@example.com");

    const meCookieRes = await fetch(`${baseUrl}/api/v1/auth/me`, {
      headers: { Cookie: cookieHeader(loginCookies) },
    });
    assert.equal(meCookieRes.status, 200);

    // 7. Refresh token rotation issues new token pair
    const refreshRes = await fetch(`${baseUrl}/api/v1/auth/refresh-token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refreshToken: firstRefreshToken }),
    });
    assert.equal(refreshRes.status, 200);
    const refreshBody = await refreshRes.json();
    const rotatedRefreshToken = refreshBody.data.refreshToken;
    assert.notEqual(rotatedRefreshToken, firstRefreshToken);

    // 8. Replaying old rotated refresh token detects reuse & revokes all sessions
    const reuseRes = await fetch(`${baseUrl}/api/v1/auth/refresh-token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refreshToken: firstRefreshToken }),
    });
    assert.equal(reuseRes.status, 401);
    const reuseBody = await reuseRes.json();
    assert.match(reuseBody.message, /reuse/i);

    const postReuseRes = await fetch(`${baseUrl}/api/v1/auth/refresh-token`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refreshToken: rotatedRefreshToken }),
    });
    assert.equal(postReuseRes.status, 401);

    // 9. Fresh login and logout revokes session + clears cookies
    const loginRes2 = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "alice@example.com",
        password: "StrongPass@123",
      }),
    });
    const loginBody2 = await loginRes2.json();

    const logoutRes = await fetch(`${baseUrl}/api/v1/auth/logout`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${loginBody2.data.accessToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ refreshToken: loginBody2.data.refreshToken }),
    });
    assert.equal(logoutRes.status, 200);

    const afterLogoutRefresh = await fetch(
      `${baseUrl}/api/v1/auth/refresh-token`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ refreshToken: loginBody2.data.refreshToken }),
      },
    );
    assert.equal(afterLogoutRefresh.status, 401);
  });

  it("locks account temporarily after repeated failed password attempts", async () => {
    await Auth.create({
      fullname: "Lockout User",
      email: "lockout@example.com",
      password: "CorrectPass@123",
      isEmailVerified: true,
    });

    for (let i = 0; i < 5; i++) {
      const failRes = await fetch(`${baseUrl}/api/v1/auth/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: "lockout@example.com",
          password: "WrongPassword1!",
        }),
      });
      assert.equal(failRes.status, 401);
    }

    const lockedRes = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "lockout@example.com",
        password: "CorrectPass@123",
      }),
    });
    assert.equal(lockedRes.status, 423);
  });

  it("supports forgot-password, reset-password, and invalidates older access tokens", async () => {
    await Auth.create({
      fullname: "Reset User",
      email: "reset@example.com",
      password: "OldPassword@123",
      isEmailVerified: true,
    });

    const loginRes = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "reset@example.com",
        password: "OldPassword@123",
      }),
    });
    const oldAccessToken = (await loginRes.json()).data.accessToken;

    // Anti-enumeration for unknown user
    const unknownForgot = await fetch(
      `${baseUrl}/api/v1/auth/forgot-password`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "nobody@example.com" }),
      },
    );
    assert.equal(unknownForgot.status, 200);
    assert.equal(store.sentEmails.length, 0);

    // Valid user forgot-password sends email
    const forgotRes = await fetch(`${baseUrl}/api/v1/auth/forgot-password`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "reset@example.com" }),
    });
    assert.equal(forgotRes.status, 200);
    assert.equal(store.sentEmails.length, 1);

    const resetToken = extractTokenFromEmail(store.sentEmails[0]);
    assert.ok(resetToken);

    const resetRes = await fetch(`${baseUrl}/api/v1/auth/reset-password`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        token: resetToken,
        newPassword: "NewPassword@456",
      }),
    });
    assert.equal(resetRes.status, 200);

    // Old access token issued before password reset must be rejected
    const oldTokenMeRes = await fetch(`${baseUrl}/api/v1/auth/me`, {
      headers: { Authorization: `Bearer ${oldAccessToken}` },
    });
    assert.equal(oldTokenMeRes.status, 401);

    // Login fails with old password, succeeds with new password
    const oldPassLogin = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "reset@example.com",
        password: "OldPassword@123",
      }),
    });
    assert.equal(oldPassLogin.status, 401);

    const newPassLogin = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "reset@example.com",
        password: "NewPassword@456",
      }),
    });
    assert.equal(newPassLogin.status, 200);
  });

  it("supports Google ID token sign-in, links local accounts safely, and protects OAuth callback state", async () => {
    setGoogleAuthHooksForTesting({
      async verifyIdToken(idToken) {
        if (idToken === "valid-google-token-user-1") {
          return {
            sub: "google-sub-111",
            email: "guser@example.com",
            email_verified: true,
            name: "Google Shopper",
            picture: "https://example.com/avatar.png",
          };
        }
        if (idToken === "unverified-google-email-token") {
          return {
            sub: "google-sub-999",
            email: "unverified@example.com",
            email_verified: false,
            name: "Unverified",
          };
        }
        throw new Error("Invalid ID token");
      },
      async exchangeCode(code) {
        if (code === "valid-oauth-code") {
          return {
            sub: "google-sub-callback",
            email: "callback@example.com",
            email_verified: true,
            name: "Callback Shopper",
            picture: "https://example.com/cb.png",
          };
        }
        throw new Error("Bad code");
      },
    });

    // Reject unverified Google email
    const unverifiedRes = await fetch(`${baseUrl}/api/v1/auth/google`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ idToken: "unverified-google-email-token" }),
    });
    assert.equal(unverifiedRes.status, 403);

    // First-time Google sign-in creates verified Google user
    const googleRes = await fetch(`${baseUrl}/api/v1/auth/google`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ credential: "valid-google-token-user-1" }),
    });
    assert.equal(googleRes.status, 200);
    const googleBody = await googleRes.json();
    assert.equal(googleBody.data.user.email, "guser@example.com");
    assert.equal(googleBody.data.user.authProvider, "google");
    assert.equal(googleBody.data.user.isEmailVerified, true);
    assert.ok(googleBody.data.accessToken);

    // Google-only user can set an initial local password using change-password while authenticated
    const setPassRes = await fetch(`${baseUrl}/api/v1/auth/change-password`, {
      method: "PATCH",
      headers: {
        Authorization: `Bearer ${googleBody.data.accessToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ newPassword: "AddedLocal@123" }),
    });
    assert.equal(setPassRes.status, 200);
    const setPassBody = await setPassRes.json();
    assert.ok(setPassBody.data.user.authProviders.includes("local"));
    assert.ok(setPassBody.data.user.authProviders.includes("google"));

    // OAuth redirect issues state cookie and Google auth URL
    const initRedirectRes = await fetch(
      `${baseUrl}/api/v1/auth/google?mode=json`,
    );
    assert.equal(initRedirectRes.status, 200);
    const initBody = await initRedirectRes.json();
    assert.ok(
      initBody.data.authUrl.startsWith("https://accounts.google.com/"),
    );
    const { jar: oauthCookies } = parseSetCookies(initRedirectRes);
    const oauthState = oauthCookies.get("google_oauth_state");
    assert.ok(oauthState);

    // Callback fails on CSRF state mismatch
    const badStateRes = await fetch(
      `${baseUrl}/api/v1/auth/google/callback?code=valid-oauth-code&state=wrong-state`,
      {
        headers: {
          Cookie: `google_oauth_state=${oauthState}`,
          Accept: "application/json",
        },
      },
    );
    assert.equal(badStateRes.status, 401);

    // Callback succeeds with matching CSRF state cookie
    const callbackRes = await fetch(
      `${baseUrl}/api/v1/auth/google/callback?code=valid-oauth-code&state=${oauthState}`,
      {
        headers: {
          Cookie: `google_oauth_state=${oauthState}`,
          Accept: "application/json",
        },
      },
    );
    assert.equal(callbackRes.status, 200);
    const callbackBody = await callbackRes.json();
    assert.equal(callbackBody.data.user.email, "callback@example.com");
    assert.ok(callbackBody.data.accessToken);
  });

  it("resends verification email safely after cooldown and invalidates prior verification token", async () => {
    const user = await Auth.create({
      fullname: "Resend User",
      email: "resend@example.com",
      password: "Password@123",
      isEmailVerified: false,
    });
    const oldToken = user.createEmailVerificationToken();
    // Simulate token issued 2 minutes ago so 60s resend cooldown is elapsed
    user.emailVerificationExpiry = new Date(
      Date.now() + 24 * 60 * 60 * 1000 - 2 * 60 * 1000,
    );
    await user.save();

    const resendRes = await fetch(
      `${baseUrl}/api/v1/auth/resend-verification`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: "resend@example.com" }),
      },
    );
    assert.equal(resendRes.status, 200);
    assert.equal(store.sentEmails.length, 1);

    const newToken = extractTokenFromEmail(store.sentEmails[0]);
    assert.ok(newToken);
    assert.notEqual(newToken, oldToken);

    const oldVerifyRes = await fetch(
      `${baseUrl}/api/v1/auth/verify-email?token=${oldToken}`,
    );
    assert.equal(oldVerifyRes.status, 400);

    const newVerifyRes = await fetch(
      `${baseUrl}/api/v1/auth/verify-email?token=${newToken}`,
    );
    assert.equal(newVerifyRes.status, 200);
  });
});
