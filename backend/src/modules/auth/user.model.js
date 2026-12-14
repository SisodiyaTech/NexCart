import crypto from "node:crypto";
import bcrypt from "bcrypt";
import mongoose from "mongoose";

const MAX_ACTIVE_SESSIONS = 5;
const MAX_FAILED_LOGIN_ATTEMPTS = 5;
const ACCOUNT_LOCK_DURATION_MS = 15 * 60 * 1000;
const BCRYPT_SALT_ROUNDS = 12;

const refreshSessionSchema = new mongoose.Schema(
  {
    tokenHash: {
      type: String,
      required: true,
    },
    jti: {
      type: String,
      required: true,
    },
    expiresAt: {
      type: Date,
      required: true,
    },
    userAgent: {
      type: String,
      default: "unknown",
    },
    ipAddress: {
      type: String,
      default: "unknown",
    },
    createdAt: {
      type: Date,
      default: Date.now,
    },
  },
  { _id: false },
);

const authSchema = new mongoose.Schema(
  {
    fullname: {
      type: String,
      required: [true, "Full name is required"],
      trim: true,
      minlength: [2, "Full name must be at least 2 characters long"],
      maxlength: [100, "Full name must not exceed 100 characters"],
    },

    email: {
      type: String,
      required: [true, "Email is required"],
      unique: true,
      lowercase: true,
      trim: true,
      index: true,
    },

    password: {
      type: String,
      minlength: [8, "Password must be at least 8 characters long"],
      select: false,
      required: function () {
        return !this.googleId && this.authProvider === "local";
      },
    },

    googleId: {
      type: String,
      unique: true,
      sparse: true,
      index: true,
      select: false,
    },

    authProvider: {
      type: String,
      enum: ["local", "google"],
      default: "local",
    },

    authProviders: {
      type: [String],
      enum: ["local", "google"],
      default: function () {
        return [this.authProvider || "local"];
      },
    },

    role: {
      type: String,
      enum: ["customer", "seller", "admin"],
      default: "customer",
    },

    avatar: {
      type: String,
      trim: true,
      default: "",
    },

    refreshTokens: {
      type: [refreshSessionSchema],
      default: [],
      select: false,
    },

    isEmailVerified: {
      type: Boolean,
      default: false,
    },

    emailVerificationToken: {
      type: String,
      select: false,
      index: true,
    },

    emailVerificationExpiry: {
      type: Date,
      select: false,
    },

    passwordResetToken: {
      type: String,
      select: false,
      index: true,
    },

    passwordResetExpiry: {
      type: Date,
      select: false,
    },

    passwordChangedAt: {
      type: Date,
      select: false,
    },

    failedLoginAttempts: {
      type: Number,
      default: 0,
      select: false,
    },

    lockUntil: {
      type: Date,
      default: null,
      select: false,
    },

    lastLoginAt: {
      type: Date,
      default: null,
    },

    isActive: {
      type: Boolean,
      default: true,
    },
  },
  {
    timestamps: true,
    toJSON: {
      transform(_doc, ret) {
        delete ret.password;
        delete ret.googleId;
        delete ret.refreshTokens;
        delete ret.emailVerificationToken;
        delete ret.emailVerificationExpiry;
        delete ret.passwordResetToken;
        delete ret.passwordResetExpiry;
        delete ret.passwordChangedAt;
        delete ret.failedLoginAttempts;
        delete ret.lockUntil;
        delete ret.__v;
        return ret;
      },
    },
  },
);

/**
 * Hashes password before persisting and records passwordChangedAt when updated.
 */
authSchema.pre("save", async function () {
  if (!this.isModified("password") || !this.password) {
    return;
  }

  this.password = await bcrypt.hash(this.password, BCRYPT_SALT_ROUNDS);

  if (!this.isNew) {
    this.passwordChangedAt = new Date();
  }
});

authSchema.methods.comparePassword = async function (candidatePassword) {
  if (!this.password || !candidatePassword) {
    return false;
  }
  return bcrypt.compare(candidatePassword, this.password);
};

authSchema.methods.isLocked = function () {
  return Boolean(this.lockUntil && this.lockUntil.getTime() > Date.now());
};

authSchema.methods.incrementFailedLogin = function () {
  if (this.lockUntil && this.lockUntil.getTime() < Date.now()) {
    this.failedLoginAttempts = 1;
    this.lockUntil = null;
    return;
  }

  this.failedLoginAttempts = (this.failedLoginAttempts || 0) + 1;

  if (this.failedLoginAttempts >= MAX_FAILED_LOGIN_ATTEMPTS) {
    this.lockUntil = new Date(Date.now() + ACCOUNT_LOCK_DURATION_MS);
  }
};

authSchema.methods.resetFailedLogins = function () {
  this.failedLoginAttempts = 0;
  this.lockUntil = null;
};

authSchema.methods.changedPasswordAfter = function (decodedOrIssuedAt) {
  if (!this.passwordChangedAt || !decodedOrIssuedAt) {
    return false;
  }

  if (typeof decodedOrIssuedAt === "object" && decodedOrIssuedAt.iatMs) {
    return this.passwordChangedAt.getTime() > decodedOrIssuedAt.iatMs;
  }

  const iatSeconds =
    typeof decodedOrIssuedAt === "object"
      ? decodedOrIssuedAt.iat
      : decodedOrIssuedAt;
  if (!iatSeconds) {
    return false;
  }

  const changedTimestamp = Math.floor(this.passwordChangedAt.getTime() / 1000);
  return changedTimestamp > iatSeconds;
};

authSchema.methods.createEmailVerificationToken = function (
  ttlMs = 24 * 60 * 60 * 1000,
) {
  const rawToken = crypto.randomBytes(32).toString("hex");
  this.emailVerificationToken = crypto
    .createHash("sha256")
    .update(rawToken)
    .digest("hex");
  this.emailVerificationExpiry = new Date(Date.now() + ttlMs);
  return rawToken;
};

authSchema.methods.createPasswordResetToken = function (ttlMs = 15 * 60 * 1000) {
  const rawToken = crypto.randomBytes(32).toString("hex");
  this.passwordResetToken = crypto
    .createHash("sha256")
    .update(rawToken)
    .digest("hex");
  this.passwordResetExpiry = new Date(Date.now() + ttlMs);
  return rawToken;
};

authSchema.methods.addRefreshSession = function (session) {
  const now = new Date();
  const activeSessions = (this.refreshTokens || []).filter(
    (item) => item.expiresAt && item.expiresAt > now,
  );
  activeSessions.push(session);

  if (activeSessions.length > MAX_ACTIVE_SESSIONS) {
    activeSessions.splice(0, activeSessions.length - MAX_ACTIVE_SESSIONS);
  }

  this.refreshTokens = activeSessions;
};

const Auth = mongoose.models.Auth || mongoose.model("Auth", authSchema);

export default Auth;
export { MAX_ACTIVE_SESSIONS };
