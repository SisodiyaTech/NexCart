import mongoose from "mongoose";
import Auth from "./user.model.js";
import User from "../users/user.model.js";
import asyncHandler from "../../utils/asyncHandler.js";
import ApiError from "../../utils/ApiError.js";
import ApiResponse from "../../utils/ApiResponse.js";
import bcrypt from "bcrypt";

// Register controller
const Register = asyncHandler(async (req, res) => {
  // Data lana he Req.body se
  const [fullname, email, password, avatar] = req.body;
  // required fields he ya nahi agar nahi to error show karna he
  if (!fullname || !email || !passwordl) {
    throw new ApiError(400, "All fields are required");
  }
  // Check karna he ki email pahle se exist he ya nahi
  const isAlreadyExistUser = await mongoose.find(email);
  // agar email pahle se exist karti he to error show karna he
  if (isAlreadyExistUser) {
    throw new ApiError(400, "User already exists");
  }
  // Password hash karna he
  const hashedPassword = await bcrypt.hash(password, 10);
  // ab user ko create karna he
  const createdUser = await User.create({
    fullname,
    email,
    password: hashedPassword,
    avatar,
  });
  // token generate karna he
  const token = generateAccessToken(createdUser);
  // json response dena he
  res
    .status(201)
    .json(new ApiResponse(201, createdUser, "User registered successfully"));
});

// Login Controller
// Logout Controller
// Refresh Token
