import ApiError from "../utils/ApiError.js";

/**
 * Validates incoming request payload (`body`, `params`, `query`) against a Zod schema.
 * Stores sanitized output on `req.validated` without mutating read-only Express 5 getters like `req.query`.
 */
const validate = (schema) => (req, res, next) => {
  const result = schema.safeParse({
    body: req.body ?? {},
    params: req.params ?? {},
    query: req.query ?? {},
  });

  if (!result.success) {
    const formattedErrors = result.error.issues.map((issue) => ({
      field: issue.path.join("."),
      message: issue.message,
    }));

    const primaryMessage =
      formattedErrors[0]?.message || "Request validation failed";

    return next(new ApiError(400, primaryMessage, formattedErrors));
  }

  req.validated = result.data;

  if (result.data.body !== undefined) {
    req.body = result.data.body;
  }

  return next();
};

export default validate;
