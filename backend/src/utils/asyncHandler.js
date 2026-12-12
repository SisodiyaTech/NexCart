/**
 * Wraps an async Express route handler and forwards rejections to error middleware.
 */
function asyncHandler(requestHandler) {
  return async function wrappedHandler(req, res, next) {
    try {
      await requestHandler(req, res, next);
    } catch (error) {
      next(error);
    }
  };
}

export default asyncHandler;
