import Auth from "../modules/auth/user.model.js";
import { verifyAccessToken } from "../modules/auth/auth.service.js";
import ApiError from "../utils/ApiError.js";
import asyncHandler from "../utils/asyncHandler.js";

/**
 * Extracts a JWT access token from Authorization Bearer header or HTTP-only cookie.
 */
function extractAccessToken(req) {
  const authHeader = req.headers?.authorization;
  if (typeof authHeader === "string" && authHeader.startsWith("Bearer ")) {
    const token = authHeader.slice(7).trim();
    if (token) {
      return token;
    }
  }

  return req.cookies?.accessToken || null;
}

/**
 * Authenticates the request using the JWT access token and attaches `req.user`.
 */
const verifyJWT = asyncHandler(async (req, _res, next) => {
  const token = extractAccessToken(req);

  if (!token) {
    throw new ApiError(401, "Authentication required");
  }

  let decoded;
  try {
    decoded = verifyAccessToken(token);
  } catch (error) {
    if (error.name === "TokenExpiredError") {
      throw new ApiError(401, "Access token expired");
    }
    throw new ApiError(401, "Invalid access token");
  }

  const user = await Auth.findById(decoded.id).select("+passwordChangedAt");
  if (!user) {
    throw new ApiError(401, "Invalid authentication token: user not found");
  }

  if (!user.isActive) {
    throw new ApiError(403, "Account is deactivated");
  }

  if (user.changedPasswordAfter(decoded)) {
    throw new ApiError(
      401,
      "Password was recently changed. Please sign in again.",
    );
  }

  req.user = user;
  req.auth = decoded;
  next();
});

/**
 * Ensures the authenticated user's email address has been verified.
 */
const requireVerifiedEmail = (req, _res, next) => {
  if (!req.user) {
    return next(new ApiError(401, "Authentication required"));
  }

  if (!req.user.isEmailVerified) {
    return next(
      new ApiError(403, "Please verify your email address before continuing"),
    );
  }

  return next();
};

/**
 * Restricts route access to users matching one of the allowed roles.
 */
const authorizeRoles = (...allowedRoles) => (req, _res, next) => {
  if (!req.user) {
    return next(new ApiError(401, "Authentication required"));
  }

  if (!allowedRoles.includes(req.user.role)) {
    return next(
      new ApiError(403, "You do not have permission to perform this action"),
    );
  }

  return next();
};

export { verifyJWT, requireVerifiedEmail, authorizeRoles };
