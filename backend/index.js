import dotenv from "dotenv";
dotenv.config();

import mongoose from "mongoose";
import connectDB from "./src/config/db.js";
import app from "./src/app.js";
import { verifyMailerConnection } from "./src/utils/mailer.js";

const REQUIRED_ENV_VARS = [
  "MONGO_URI",
  "JWT_ACCESS_SECRET",
  "JWT_REFRESH_SECRET",
];

function validateStartupEnv() {
  const missing = REQUIRED_ENV_VARS.filter(
    (key) => !process.env[key] || !String(process.env[key]).trim(),
  );

  if (missing.length > 0) {
    console.error(
      `Missing required environment variables: ${missing.join(", ")}`,
    );
    process.exit(1);
  }
}

const port = Number(process.env.PORT) || 5000;
let server;

async function startServer() {
  validateStartupEnv();
  await connectDB();

  verifyMailerConnection().then((status) => {
    if (status.configured && status.verified) {
      console.log("SMTP transporter verified successfully");
    } else if (!status.configured) {
      console.warn(
        "SMTP credentials not set; email sending will use development fallback unless configured",
      );
    }
  });

  server = app.listen(port, () => {
    console.log(`Server is connected to port : ${port}`);
  });
}

async function shutdown(signal) {
  console.log(`${signal} received. Shutting down gracefully...`);

  if (server) {
    await new Promise((resolve) => server.close(resolve));
  }

  await mongoose.connection.close();
  process.exit(0);
}

process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));

startServer();
