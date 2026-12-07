import express from "express";
import dotenv from "dotenv";
import cors from "cors";
import helmet from "helmet";
import errorMiddleware from "./src/middleware/error.middleware.js";
import cookieParser from "cookie-parser";
import rateLimiter from "express-rate-limit";
import connectDB from "./src/config/db.js";
dotenv.config();

const app = express();
const port = process.env.PORT || 5000;

connectDB();

app.use(cookieParser());
app.use(cors());
app.use(rateLimiter());
app.use(helmet());

app.get("/", (req, res) => {
  res.send(`Your api is working properly on port : ${port}`);
});

app.use(errorMiddleware);

app.listen(port, () => {
  console.log(`Server is connected to port : ${port}`);
});
