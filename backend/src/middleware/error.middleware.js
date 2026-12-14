import ApiError from "../utils/ApiError.js";

/**
 * Normalizes known Mongoose, JWT, Zod, and syntax errors into ApiError instances
 * before sending a structured JSON error response.
 */
const errorMiddleware = (err, req, res, next) => {
  let error = err;

  if (!(error instanceof ApiError)) {
    let statusCode = error.statusCode || error.status || 500;
    let message = error.message || "Internal Server Error";
    let errors = error.errors || [];

    if (error.name === "ValidationError") {
      statusCode = 400;
      message = "Validation failed";
      errors = Object.values(error.errors || {}).map((item) => ({
        field: item.path,
        message: item.message,
      }));
    } else if (error.name === "CastError") {
      statusCode = 400;
      message = `Invalid value for field: ${error.path}`;
    } else if (error.code === 11000) {
      statusCode = 409;
      const duplicateFields = Object.keys(error.keyPattern || error.keyValue || {});
      message = duplicateFields.length
        ? `${duplicateFields.join(", ")} already exists`
        : "Duplicate field value entered";
    } else if (error.name === "JsonWebTokenError") {
      statusCode = 401;
      message = "Invalid authentication token";
    } else if (error.name === "TokenExpiredError") {
      statusCode = 401;
      message = "Authentication token has expired";
    } else if (error.type === "entity.parse.failed" || error instanceof SyntaxError) {
      statusCode = 400;
      message = "Malformed JSON request body";
    }

    error = new ApiError(statusCode, message, errors, error.stack);
  }

  const statusCode = error.statusCode || 500;
  const isServerError = statusCode >= 500;

  if (isServerError && process.env.NODE_ENV !== "test") {
    console.error(`[Error] ${req.method} ${req.originalUrl}:`, err);
  }

  return res.status(statusCode).json({
    success: false,
    statusCode,
    message: isServerError && process.env.NODE_ENV === "production"
      ? "Internal Server Error"
      : error.message,
    errors: error.errors || [],
    ...(process.env.NODE_ENV === "development" && {
      stack: error.stack,
    }),
  });
};

export default errorMiddleware;
