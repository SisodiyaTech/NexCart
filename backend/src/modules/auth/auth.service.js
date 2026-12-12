import jwt from "jsonwebtoken";

const getUserId = (userOrId) => userOrId?._id || userOrId;

const generateRefreshToken = (userOrId) => {
  return jwt.sign({ id: getUserId(userOrId) }, process.env.JWT_REFRESH_SECRET, {
    expiresIn: "30d",
  });
};

const generateAccessToken = (userOrId) => {
  return jwt.sign({ id: getUserId(userOrId) }, process.env.JWT_ACCESS_SECRET, {
    expiresIn: "1h",
  });
};

const verifyAccessToken = (token) => {
  return jwt.verify(token, process.env.JWT_ACCESS_SECRET);
};

const verifyRefreshToken = (token) => {
  return jwt.verify(token, process.env.JWT_REFRESH_SECRET);
};

export {
  generateAccessToken,
  generateRefreshToken,
  verifyAccessToken,
  verifyRefreshToken,
};
