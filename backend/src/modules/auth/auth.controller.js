import Auth from "./user.model.js";
import asyncHandler from "../../utils/asyncHandler.js";
import ApiError from "../../utils/ApiError.js";
import ApiResponse from "../../utils/ApiResponse.js";
import {
  sendVerificationEmail,
  sendPasswordResetEmail,
  sendPasswordChangedEmail,
} from "../../utils/mailer.js";
import {
  hashToken,
  safeEqual,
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
} from "./auth.service.js";

const EMAIL_VERIFICATION_TTL_MS = 24 * 60 * 60 * 1000;
const RESEND_VERIFICATION_COOLDOWN_MS = 60 * 1000;
const PASSWORD_RESET_TTL_MS = 15 * 60 * 1000;

/**
 * Registers a new local account and dispatches an email verification link.
 */
const Register = asyncHandler(async (req, res) => {
  const { fullname, email, password } = req.body;

  const existingUser = await Auth.findOne({ email });
  if (existingUser) {
    if (!existingUser.isEmailVerified) {
      throw new ApiError(
        409,
        "An unverified account with this email already exists. Please check your inbox or request a new verification email.",
      );
    }
    throw new ApiError(409, "An account with this email already exists");
  }

  const user = new Auth({
    fullname,
    email,
    password,
    authProvider: "local",
    authProviders: ["local"],
    isEmailVerified: false,
  });

  const rawVerificationToken = user.createEmailVerificationToken(
    EMAIL_VERIFICATION_TTL_MS,
  );

  await user.save();

  const verificationUrl = buildEmailVerificationUrl(rawVerificationToken, req);

  try {
    await sendVerificationEmail({
      to: user.email,
      fullname: user.fullname,
      verificationUrl,
      expiresInLabel: "24 hours",
    });
  } catch (error) {
    // Roll back newly created unverified user so the user can retry registration cleanly.
    await Auth.deleteOne({ _id: user._id, isEmailVerified: false });
    throw new ApiError(
      502,
      `Failed to dispatch verification email: ${error.message}`,
    );
  }

  return res.status(201).json(
    new ApiResponse(
      201,
      { user: user.toJSON() },
      "Registration successful. Please verify your email address before signing in.",
    ),
  );
});

/**
 * Verifies a user's email address using the one-time token and opens an authenticated session.
 */
const verifyEmail = asyncHandler(async (req, res) => {
  const rawToken = req.body?.token || req.query?.token;
  if (!rawToken) {
    throw new ApiError(400, "Verification token is required");
  }

  const tokenHash = hashToken(rawToken);
  const user = await Auth.findOne({
    emailVerificationToken: tokenHash,
    emailVerificationExpiry: { $gt: new Date() },
  }).select("+emailVerificationToken +emailVerificationExpiry +refreshTokens");

  if (!user) {
    throw new ApiError(400, "Invalid or expired email verification token");
  }

  if (!user.isActive) {
    throw new ApiError(403, "Account is deactivated");
  }

  user.isEmailVerified = true;
  user.emailVerificationToken = undefined;
  user.emailVerificationExpiry = undefined;

  const { accessToken, refreshToken } = await issueAuthSession(user, req);
  setAuthCookies(res, accessToken, refreshToken);

  return res.status(200).json(
    new ApiResponse(
      200,
      {
        user: user.toJSON(),
        accessToken,
        refreshToken,
      },
      "Email verified successfully",
    ),
  );
});

/**
 * Re-sends an email verification link without leaking whether an email is registered.
 */
const resendVerificationEmail = asyncHandler(async (req, res) => {
  const { email } = req.body;
  const genericMessage =
    "If an unverified account exists for that email, a verification link has been sent.";

  const user = await Auth.findOne({ email }).select(
    "+emailVerificationToken +emailVerificationExpiry",
  );

  if (!user || !user.isActive || user.isEmailVerified) {
    return res.status(200).json(new ApiResponse(200, null, genericMessage));
  }

  if (user.emailVerificationExpiry) {
    const issuedAtMs =
      user.emailVerificationExpiry.getTime() - EMAIL_VERIFICATION_TTL_MS;
    if (Date.now() - issuedAtMs < RESEND_VERIFICATION_COOLDOWN_MS) {
      return res.status(200).json(new ApiResponse(200, null, genericMessage));
    }
  }

  const rawToken = user.createEmailVerificationToken(EMAIL_VERIFICATION_TTL_MS);
  await user.save();

  const verificationUrl = buildEmailVerificationUrl(rawToken, req);

  try {
    await sendVerificationEmail({
      to: user.email,
      fullname: user.fullname,
      verificationUrl,
      expiresInLabel: "24 hours",
    });
  } catch (error) {
    user.emailVerificationToken = undefined;
    user.emailVerificationExpiry = undefined;
    await user.save();
    throw new ApiError(
      502,
      `Failed to send verification email: ${error.message}`,
    );
  }

  return res.status(200).json(new ApiResponse(200, null, genericMessage));
});

/**
 * Authenticates an email + password user and issues rotated JWT tokens + HTTP-only cookies.
 */
const Login = asyncHandler(async (req, res) => {
  const { email, password } = req.body;

  const user = await Auth.findOne({ email }).select(
    "+password +refreshTokens +failedLoginAttempts +lockUntil +googleId",
  );

  if (!user) {
    throw new ApiError(401, "Invalid email or password");
  }

  if (!user.isActive) {
    throw new ApiError(
      403,
      "Your account has been deactivated. Please contact support.",
    );
  }

  if (user.isLocked()) {
    const remainingMinutes = Math.max(
      1,
      Math.ceil((user.lockUntil.getTime() - Date.now()) / (60 * 1000)),
    );
    throw new ApiError(
      423,
      `Account temporarily locked due to repeated failed attempts. Try again in ${remainingMinutes} minute(s).`,
    );
  }

  if (!user.password) {
    throw new ApiError(
      400,
      "This account was created with Google Sign-In. Please sign in with Google or reset your password.",
    );
  }

  const isPasswordValid = await user.comparePassword(password);
  if (!isPasswordValid) {
    user.incrementFailedLogin();
    await user.save();
    throw new ApiError(401, "Invalid email or password");
  }

  if (!user.isEmailVerified) {
    throw new ApiError(
      403,
      "Please verify your email address before signing in.",
    );
  }

  user.resetFailedLogins();
  const { accessToken, refreshToken } = await issueAuthSession(user, req);
  setAuthCookies(res, accessToken, refreshToken);

  return res.status(200).json(
    new ApiResponse(
      200,
      {
        user: user.toJSON(),
        accessToken,
        refreshToken,
      },
      "Login successful",
    ),
  );
});

/**
 * Authenticates or registers a user via Google Sign-In ID token (`idToken` or `credential`).
 */
const googleTokenLogin = asyncHandler(async (req, res) => {
  const rawIdToken = req.body.idToken || req.body.credential;
  const googleProfile = await verifyGoogleIdToken(rawIdToken);

  const user = await findOrCreateGoogleUser(googleProfile);
  user.resetFailedLogins();

  const { accessToken, refreshToken } = await issueAuthSession(user, req);
  setAuthCookies(res, accessToken, refreshToken);

  return res.status(200).json(
    new ApiResponse(
      200,
      {
        user: user.toJSON(),
        accessToken,
        refreshToken,
      },
      "Google authentication successful",
    ),
  );
});

/**
 * Initiates Google OAuth 2.0 browser redirect flow with CSRF state cookie.
 */
const googleAuthRedirect = asyncHandler(async (req, res) => {
  const { authUrl, state, oauthStateCookieOptions } =
    createGoogleAuthorizationRedirect(req);

  res.cookie("google_oauth_state", state, oauthStateCookieOptions);

  if (req.query?.mode === "json") {
    return res
      .status(200)
      .json(new ApiResponse(200, { authUrl }, "Google auth URL generated"));
  }

  return res.redirect(authUrl);
});

/**
 * Handles Google OAuth 2.0 callback, verifies CSRF state, creates session, and redirects client.
 */
const googleAuthCallback = asyncHandler(async (req, res) => {
  const expectedState = req.cookies?.google_oauth_state;
  res.clearCookie("google_oauth_state", getBaseCookieOptions());

  if (req.query?.error) {
    const errorMsg = String(req.query.error);
    if (process.env.CLIENT_URL) {
      return res.redirect(buildClientUrl("/login", { error: errorMsg }));
    }
    throw new ApiError(400, `Google OAuth denied: ${errorMsg}`);
  }

  const { code, state } = req.query;
  if (
    !code ||
    !state ||
    !expectedState ||
    !safeEqual(String(state), String(expectedState))
  ) {
    throw new ApiError(401, "Invalid or expired Google OAuth state");
  }

  const googleProfile = await exchangeGoogleCodeForProfile(String(code), req);
  const user = await findOrCreateGoogleUser(googleProfile);
  user.resetFailedLogins();

  const { accessToken, refreshToken } = await issueAuthSession(user, req);
  setAuthCookies(res, accessToken, refreshToken);

  if (process.env.CLIENT_URL && req.accepts(["html", "json"]) === "html") {
    const successPath = process.env.GOOGLE_AUTH_SUCCESS_PATH || "/";
    return res.redirect(
      buildClientUrl(successPath, { auth: "google_success" }),
    );
  }

  return res.status(200).json(
    new ApiResponse(
      200,
      {
        user: user.toJSON(),
        accessToken,
        refreshToken,
      },
      "Google authentication successful",
    ),
  );
});

/**
 * Issues a rotated access + refresh token pair and invalidates compromised sessions on reuse.
 */
const refreshAccessToken = asyncHandler(async (req, res) => {
  const rawRefreshToken = req.cookies?.refreshToken || req.body?.refreshToken;

  const { user, accessToken, refreshToken } = await rotateRefreshSession({
    rawRefreshToken,
    req,
  });

  setAuthCookies(res, accessToken, refreshToken);

  return res.status(200).json(
    new ApiResponse(
      200,
      {
        user: user.toJSON(),
        accessToken,
        refreshToken,
      },
      "Access token refreshed successfully",
    ),
  );
});

/**
 * Initiates a password reset flow and emails a short-lived one-time reset token.
 */
const forgotPassword = asyncHandler(async (req, res) => {
  const { email } = req.body;
  const genericMessage =
    "If an account exists for that email, a password reset link has been sent.";

  const user = await Auth.findOne({ email }).select(
    "+passwordResetToken +passwordResetExpiry",
  );

  if (!user || !user.isActive) {
    return res.status(200).json(new ApiResponse(200, null, genericMessage));
  }

  const rawResetToken = user.createPasswordResetToken(PASSWORD_RESET_TTL_MS);
  await user.save();

  const resetUrl = buildPasswordResetUrl(rawResetToken, req);

  try {
    await sendPasswordResetEmail({
      to: user.email,
      fullname: user.fullname,
      resetUrl,
      expiresInLabel: "15 minutes",
    });
  } catch (error) {
    user.passwordResetToken = undefined;
    user.passwordResetExpiry = undefined;
    await user.save();
    throw new ApiError(
      502,
      `Failed to send password reset email: ${error.message}`,
    );
  }

  return res.status(200).json(new ApiResponse(200, null, genericMessage));
});

/**
 * Resets user password using a valid one-time token and revokes all active sessions.
 */
const resetPassword = asyncHandler(async (req, res) => {
  const { token, newPassword } = req.body;
  const tokenHash = hashToken(token);

  const user = await Auth.findOne({
    passwordResetToken: tokenHash,
    passwordResetExpiry: { $gt: new Date() },
  }).select("+passwordResetToken +passwordResetExpiry +refreshTokens +password");

  if (!user) {
    throw new ApiError(400, "Invalid or expired password reset token");
  }

  if (!user.isActive) {
    throw new ApiError(403, "Account is deactivated");
  }

  user.password = newPassword;
  user.passwordResetToken = undefined;
  user.passwordResetExpiry = undefined;
  user.isEmailVerified = true;
  user.emailVerificationToken = undefined;
  user.emailVerificationExpiry = undefined;
  user.refreshTokens = [];
  user.resetFailedLogins();

  const providers = new Set(user.authProviders || [user.authProvider || "local"]);
  providers.add("local");
  user.authProviders = [...providers];

  await user.save();
  clearAuthCookies(res);

  try {
    await sendPasswordChangedEmail({
      to: user.email,
      fullname: user.fullname,
    });
  } catch {
    // Password reset already succeeded; confirmation alert failure should not fail the request.
  }

  return res
    .status(200)
    .json(
      new ApiResponse(
        200,
        null,
        "Password reset successful. Please sign in with your new password.",
      ),
    );
});

/**
 * Allows an authenticated user to change (or set, for Google-only accounts) their password.
 */
const changePassword = asyncHandler(async (req, res) => {
  const { currentPassword, newPassword } = req.body;

  const user = await Auth.findById(req.user._id).select(
    "+password +refreshTokens",
  );

  if (!user) {
    throw new ApiError(404, "User not found");
  }

  if (user.password) {
    if (!currentPassword) {
      throw new ApiError(400, "Current password is required");
    }

    const isMatch = await user.comparePassword(currentPassword);
    if (!isMatch) {
      throw new ApiError(401, "Current password is incorrect");
    }
  }

  user.password = newPassword;
  user.refreshTokens = [];

  const providers = new Set(user.authProviders || [user.authProvider || "local"]);
  providers.add("local");
  user.authProviders = [...providers];

  await user.save();

  const { accessToken, refreshToken } = await issueAuthSession(user, req);
  setAuthCookies(res, accessToken, refreshToken);

  try {
    await sendPasswordChangedEmail({
      to: user.email,
      fullname: user.fullname,
    });
  } catch {
    // Non-blocking notification.
  }

  return res.status(200).json(
    new ApiResponse(
      200,
      {
        user: user.toJSON(),
        accessToken,
        refreshToken,
      },
      "Password updated successfully",
    ),
  );
});

/**
 * Signs out the current session (or all sessions when `allDevices: true`) and clears cookies.
 */
const logout = asyncHandler(async (req, res) => {
  const rawRefreshToken = req.cookies?.refreshToken || req.body?.refreshToken;
  const revokeAll = Boolean(req.body?.allDevices);

  await revokeUserSessions({
    userId: req.user._id,
    rawRefreshToken,
    revokeAll,
  });

  clearAuthCookies(res);

  return res
    .status(200)
    .json(new ApiResponse(200, null, "Logged out successfully"));
});

/**
 * Returns the authenticated user's profile.
 */
const getMe = asyncHandler(async (req, res) => {
  return res.status(200).json(
    new ApiResponse(
      200,
      { user: req.user?.toJSON ? req.user.toJSON() : req.user },
      "Current user fetched successfully",
    ),
  );
});

export {
  Register,
  Login,
  verifyEmail,
  resendVerificationEmail,
  googleTokenLogin,
  googleAuthRedirect,
  googleAuthCallback,
  refreshAccessToken,
  forgotPassword,
  resetPassword,
  changePassword,
  logout,
  getMe,
};
