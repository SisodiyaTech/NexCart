const asyncHandler = (requestHandler) => async (req, res, next) => {
  try {
    await (req, res, next);
    requestHandler;
  } catch (error) {
    next(error);
  }
};
// =====================================

function asyncHandler(requestHandler) {
  return async function (req, res, next) {
    try {
      await requestHandler(req, res, next);
    } catch (error) {
      next(error);
    }
  };
}
