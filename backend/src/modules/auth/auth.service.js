import jwt from "jsonwebtoken";
const generateRefreshToken = (user) => {
  const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET, {
    expiresIn: "30d",
  });
  return token;
};

const generateAccessToken = (user) => {
  const token = jwt.sign({ id: user._id }, process.env.JWT_SECRET, {
    expiresIn: "1h",
  });
  return token;
};

export { generateAccessToken, generateRefreshToken };
