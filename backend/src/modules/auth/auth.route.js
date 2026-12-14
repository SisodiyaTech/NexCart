import { Router } from "express";
import rateLimit from "express-rate-limit";
import validate from "../../middleware/validate.middleware.js";
import { verifyJWT } from "../../middleware/auth.middleware.js";
import {
  registerSchema,
  loginSchema,
  verifyEmailSchema,
  resendVerificationSchema,
  googleIdTokenSchema,
  refreshTokenSchema,
  logoutSchema,
  forgotPasswordSchema,
  resetPasswordSchema,
  changePasswordSchema,
} from "./auth.validation.js";
import {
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
} from "./auth.controller.js";

const router = Router();

/**
 * Builds an endpoint-specific Express rate limiter that returns JSON consistent with ApiError.
 */
function createAuthLimiter({ windowMs, max, message }) {
  return rateLimit({
    windowMs,
    max,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    skip: () => process.env.DISABLE_RATE_LIMIT === "true",
    handler: (_req, res) => {
      return res.status(429).json({
        success: false,
        statusCode: 429,
        message,
        errors: [],
      });
    },
  });
}

const registerLimiter = createAuthLimiter({
  windowMs: 15 * 60 * 1000,
  max: 10,
  message: "Too many registration attempts. Please try again later.",
});

const loginLimiter = createAuthLimiter({
  windowMs: 15 * 60 * 1000,
  max: 15,
  message: "Too many sign-in attempts. Please try again later.",
});

const strictEmailLimiter = createAuthLimiter({
  windowMs: 15 * 60 * 1000,
  max: 5,
  message: "Too many email requests. Please wait before trying again.",
});

const refreshLimiter = createAuthLimiter({
  windowMs: 15 * 60 * 1000,
  max: 40,
  message: "Too many token refresh requests. Please try again later.",
});

const authActionLimiter = createAuthLimiter({
  windowMs: 15 * 60 * 1000,
  max: 25,
  message: "Too many authentication requests. Please try again later.",
});

// Registration & Email Verification
router.post("/register", registerLimiter, validate(registerSchema), Register);
router.post(
  "/verify-email",
  authActionLimiter,
  validate(verifyEmailSchema),
  verifyEmail,
);
router.get(
  "/verify-email",
  authActionLimiter,
  validate(verifyEmailSchema),
  verifyEmail,
);
router.post(
  "/resend-verification",
  strictEmailLimiter,
  validate(resendVerificationSchema),
  resendVerificationEmail,
);

// Local & Google Authentication
router.post("/login", loginLimiter, validate(loginSchema), Login);
router.post(
  "/google",
  loginLimiter,
  validate(googleIdTokenSchema),
  googleTokenLogin,
);
router.get("/google", authActionLimiter, googleAuthRedirect);
router.get("/google/callback", authActionLimiter, googleAuthCallback);

// Token Lifecycle & Password Recovery
router.post(
  "/refresh-token",
  refreshLimiter,
  validate(refreshTokenSchema),
  refreshAccessToken,
);
router.post(
  "/forgot-password",
  strictEmailLimiter,
  validate(forgotPasswordSchema),
  forgotPassword,
);
router.post(
  "/reset-password",
  authActionLimiter,
  validate(resetPasswordSchema),
  resetPassword,
);

// Authenticated User Session Actions
router.post(
  "/change-password",
  verifyJWT,
  authActionLimiter,
  validate(changePasswordSchema),
  changePassword,
);
router.patch(
  "/change-password",
  verifyJWT,
  authActionLimiter,
  validate(changePasswordSchema),
  changePassword,
);
router.post("/logout", verifyJWT, validate(logoutSchema), logout);
router.get("/me", verifyJWT, getMe);

export default router;
