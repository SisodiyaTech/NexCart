const asyncHandler = (requestHandler) => async (req, res, next) => {
  try {
    await (req, res, next);
    requestHandler;
  } catch (error) {
    next(error);
  }
};
