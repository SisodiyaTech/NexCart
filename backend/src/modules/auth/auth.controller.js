import mongoose from "mongoose";
import User from "./user.model.js";
import asyncHandler from "../../utils/asyncHandler.js";
import ApiError from "../../utils/ApiError.js";
import ApiResponse from "../../utils/ApiResponse.js";
import bcrypt from "bcrypt";
import { verifyRefreshToken } from "./auth.service.js";

// Register controller
const Register = asyncHandler(async (req, res) => {
  // Data lana he Req.body se
  const { fullname, email, password, avatar } = req.body;
  // required fields he ya nahi agar nahi to error show karna he
  if (!fullname || !email || !password) {
    throw new ApiError(400, "All fields are required");
  }
  const normalizedEmail = email.trim().toLowerCase();
  // Check karna he ki email pahle se exist he ya nahi
  const isAlreadyExistUser = await User.findOne({ email: normalizedEmail }); // agar email pahle se exist karti he to error show karna he
  if (isAlreadyExistUser) {
    throw new ApiError(400, "User already exists");
  }
  // Password hash karna he
  const hashedPassword = await bcrypt.hash(password, 10);

  // token generate karna he
  const accessToken = await generateAccessToken(createdUser);
  const refreshToken = await generateRefreshToken(createdUser);

  // ab user ko create karna he
  const createdUser = await User.create({
    fullname,
    email,
    password: hashedPassword,
    avatar,
    refreshToken,
  });

  const userResponse = await User.findById(createdUser._id).select(
    "-password -refreshToken",
  );

  // json response dena he

  res
    .status(201)
    .cookie("accessToken", accessToken, {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "strict",
    })
    .cookie("refreshToken", refreshToken, {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "strict",
    })
    .json(new ApiResponse(201, userResponse, "User registered successfully"));
});

// Login Controller
const Login = asyncHandler(async (req, res) => {
  const { email, password } = req.body;

  if (!email || !password) {
    throw new ApiError(400, "All fields are required");
  }
  const normalizedEmail = email.trim().toLowerCase();

  const isUserExist = await User.findOne({ email: normalizedEmail });

  if (!isUserExist) {
    throw new ApiError(404, "user not found with this credential");
  }

  const isPasswordCorrect = await bcrypt.compare(
    password,
    isUserExist.hashedPassword,
  );

  if (!isPasswordCorrect) {
    throw new ApiError(401, "invalid credencials");
  }

  const accessToken = await generateAccessToken(isUserExist._id);
  const refreshToken = await generateRefreshToken(isUserExist._id);

  const userResponse = await User.findById(isUserExist._id).select(
    "-password -refreshToken",
  );

  return res
    .status(200)
    .cookie("accessToken", accessToken, {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "strict",
    })
    .cookie("refreshToken", refreshToken, {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "strict",
    })
    .json(new ApiResponse(200, userResponse, "user login successfully"));
});

// Logout Controller
const logout = asyncHandler(async (req, res) => {
  const { userId } = req.params;

  const user = await User.findByIdAndUpdate(userId, {
    $unset: { refreshToken: 1 },
  });

  if (!user) {
    throw new ApiError(404, "user not found");
  }

  return res
    .status(200)
    .clearCookie("accessToken", {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "strict",
    })
    .json(new ApiResponse(200, null, "user logout successfully"));
});

// Refresh Access Token
const refreshAccessToken = asyncHandler(async (req, res) => {
  // 1. Cookie se refreshToken lena
  const { refreshToken } = req.cookies;

  if (!refreshToken) {
    throw new ApiError(401, "refresh token not found");
  }

  // 2. JWT verify karna
  let decodedToken;

  decodedToken = await verifyRefreshToken(refreshToken);
  if (!decodedToken) {
    throw new ApiError(401, "invalid or expired refresh token");
  }

  // 3. MongoDB mein user find karna
  const user = await User.findById(decodedToken.id);

  if (!user) {
    throw new ApiError(401, "user not found");
  }

  // 4. Database refreshToken verify karna
  if (user.refreshToken !== refreshToken) {
    throw new ApiError(401, "refresh token mismatch");
  }

  // 5. New accessToken generate karna
  const newAccessToken = await generateAccessToken(user._id);

  // 6. Cookie mein set karna
  const cookieOptions = {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict",
  };

  return res
    .status(200)
    .cookie("accessToken", newAccessToken, {
      ...cookieOptions,
      maxAge: 15 * 60 * 1000,
    })
    .json(
      new ApiResponse(
        200,
        { accessToken: newAccessToken },
        "access token refreshed successfully",
      ),
    );
});

// get me controller
const getMe = asyncHandler(async (req, res) => {
  return res
    .status(200)
    .json(new ApiResponse(200, req.user, "user fetched successfully"));
});

export { Register, Login, logout, refreshAccessToken, getMe };
