import bcrypt from "bcrypt";
import User from "./user.model.js";
import asyncHandler from "../../utils/asyncHandler.js";
import ApiError from "../../utils/ApiError.js";
import ApiResponse from "../../utils/ApiResponse.js";
import {
  generateAccessToken,
  generateRefreshToken,
  verifyRefreshToken,
} from "./auth.service.js";

const getCookieOptions = (maxAge) => {
  const options = {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict",
  };
  if (typeof maxAge === "number") {
    options.maxAge = maxAge;
  }
  return options;
};

// Register controller
const Register = asyncHandler(async (req, res) => {
  const { fullname, email, password, avatar } = req.body || {};

  if (!fullname || !email || !password) {
    throw new ApiError(400, "All fields are required");
  }

  const normalizedEmail = email.trim().toLowerCase();
  const isAlreadyExistUser = await User.findOne({ email: normalizedEmail });
  if (isAlreadyExistUser) {
    throw new ApiError(400, "User already exists");
  }

  const hashedPassword = await bcrypt.hash(password, 10);

  const createdUser = await User.create({
    fullname: fullname.trim(),
    email: normalizedEmail,
    password: hashedPassword,
    avatar,
  });

  const accessToken = generateAccessToken(createdUser);
  const refreshToken = generateRefreshToken(createdUser);

  createdUser.refreshToken = refreshToken;
  await createdUser.save({ validateBeforeSave: false });

  const userResponse = await User.findById(createdUser._id).select(
    "-password -refreshToken",
  );

  return res
    .status(201)
    .cookie("accessToken", accessToken, getCookieOptions())
    .cookie("refreshToken", refreshToken, getCookieOptions())
    .json(new ApiResponse(201, userResponse, "User registered successfully"));
});

// Login Controller
const Login = asyncHandler(async (req, res) => {
  const { email, password } = req.body || {};

  if (!email || !password) {
    throw new ApiError(400, "All fields are required");
  }

  const normalizedEmail = email.trim().toLowerCase();
  const isUserExist = await User.findOne({ email: normalizedEmail }).select(
    "+password",
  );

  if (!isUserExist) {
    throw new ApiError(404, "User not found with these credentials");
  }

  const isPasswordCorrect = await bcrypt.compare(
    password,
    isUserExist.password,
  );

  if (!isPasswordCorrect) {
    throw new ApiError(401, "Invalid credentials");
  }

  const accessToken = generateAccessToken(isUserExist);
  const refreshToken = generateRefreshToken(isUserExist);

  isUserExist.refreshToken = refreshToken;
  isUserExist.lastLoginAt = new Date();
  await isUserExist.save({ validateBeforeSave: false });

  const userResponse = await User.findById(isUserExist._id).select(
    "-password -refreshToken",
  );

  return res
    .status(200)
    .cookie("accessToken", accessToken, getCookieOptions())
    .cookie("refreshToken", refreshToken, getCookieOptions())
    .json(new ApiResponse(200, userResponse, "User logged in successfully"));
});

// Logout Controller
const logout = asyncHandler(async (req, res) => {
  const userId = req.user?._id || req.params?.userId;

  if (!userId) {
    throw new ApiError(400, "User ID is required");
  }

  const user = await User.findByIdAndUpdate(userId, {
    $unset: { refreshToken: 1 },
  });

  if (!user) {
    throw new ApiError(404, "User not found");
  }

  const clearOptions = getCookieOptions();

  return res
    .status(200)
    .clearCookie("accessToken", clearOptions)
    .clearCookie("refreshToken", clearOptions)
    .json(new ApiResponse(200, null, "User logged out successfully"));
});

// Refresh Access Token
const refreshAccessToken = asyncHandler(async (req, res) => {
  const incomingRefreshToken =
    req.cookies?.refreshToken || req.body?.refreshToken;

  if (!incomingRefreshToken) {
    throw new ApiError(401, "Refresh token not found");
  }

  let decodedToken;
  try {
    decodedToken = verifyRefreshToken(incomingRefreshToken);
  } catch {
    throw new ApiError(401, "Invalid or expired refresh token");
  }

  if (!decodedToken?.id) {
    throw new ApiError(401, "Invalid refresh token payload");
  }

  const user = await User.findById(decodedToken.id).select("+refreshToken");

  if (!user) {
    throw new ApiError(401, "User not found");
  }

  if (user.refreshToken !== incomingRefreshToken) {
    throw new ApiError(401, "Refresh token mismatch");
  }

  const newAccessToken = generateAccessToken(user);

  return res
    .status(200)
    .cookie("accessToken", newAccessToken, getCookieOptions(15 * 60 * 1000))
    .json(
      new ApiResponse(
        200,
        { accessToken: newAccessToken },
        "Access token refreshed successfully",
      ),
    );
});

// Get Me Controller
const getMe = asyncHandler(async (req, res) => {
  return res
    .status(200)
    .json(new ApiResponse(200, req.user, "User fetched successfully"));
});

export { Register, Login, logout, refreshAccessToken, getMe };
