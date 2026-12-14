import ApiError from "../utils/ApiError.js";

/**
 * Forwards unmatched HTTP requests to the global error handler as a 404 ApiError.
 */
const notFoundMiddleware = (req, res, next) => {
  next(new ApiError(404, `Route not found: ${req.method} ${req.originalUrl}`));
};

export default notFoundMiddleware;
