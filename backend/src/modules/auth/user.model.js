import mongoose from "mongoose";

const authSchema = new mongoose.Schema(
  {
  fullname: {
    type: String,
    required: [true, "Name is required"],
    trim: true,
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
    required: [true, "Password is required"],
    minlength: [8, "Password must be at least 8 characters"],
    select: false,
  },

  avatar: {
    type: String,
  },

  refreshToken: {
    type: String,
    default: null,
    select: false,
  },

  isEmailVerified: {
    type: Boolean,
    default: false,
  },

  emailVerificationToken: {
    type: String,
    default: null,
    select: false,
  },

  emailVerificationExpiry: {
    type: Date,
    default: null,
    select: false,
  },

  passwordResetToken: {
    type: String,
    default: null,
    select: false,
  },

  passwordResetExpiry: {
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
  { timestamps: true },
);

const Auth = mongoose.models.Auth || mongoose.model("Auth", authSchema);

export default Auth;
