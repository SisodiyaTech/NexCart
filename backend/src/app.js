import express from "express";
import cors from "cors";
import helmet from "helmet";
import cookieParser from "cookie-parser";
import rateLimit from "express-rate-limit";
import authRoutes from "./modules/auth/auth.route.js";
import notFoundMiddleware from "./middleware/not-found.middleware.js";
import errorMiddleware from "./middleware/error.middleware.js";

/**
 * Resolves the CORS origin allowlist from `CORS_ORIGINS` and `CLIENT_URL`.
 */
function getAllowedOrigins() {
  const configured = [process.env.CORS_ORIGINS, process.env.CLIENT_URL]
    .filter(Boolean)
    .flatMap((entry) => entry.split(","))
    .map((origin) => origin.trim().replace(/\/+$/, ""))
    .filter(Boolean);

  return new Set(configured);
}

/**
 * Creates and configures the Express 5 application instance.
 */
function createApp() {
  const app = express();

  const trustProxy =
    process.env.TRUST_PROXY !== undefined
      ? process.env.TRUST_PROXY === "false"
        ? false
        : Number(process.env.TRUST_PROXY) || 1
      : 1;
  app.set("trust proxy", trustProxy);

  app.use(helmet());

  app.use(
    cors({
      origin(origin, callback) {
        if (!origin) {
          return callback(null, true);
        }

        const normalizedOrigin = origin.replace(/\/+$/, "");
        const allowedOrigins = getAllowedOrigins();

        if (
          allowedOrigins.size === 0 ||
          allowedOrigins.has(normalizedOrigin)
        ) {
          return callback(null, true);
        }

        return callback(new Error("Origin not allowed by CORS policy"));
      },
      credentials: true,
      methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
      allowedHeaders: ["Content-Type", "Authorization"],
    }),
  );

  app.use(
    rateLimit({
      windowMs: 15 * 60 * 1000,
      max: Number(process.env.GLOBAL_RATE_LIMIT_MAX) || 300,
      standardHeaders: "draft-8",
      legacyHeaders: false,
      skip: () => process.env.DISABLE_RATE_LIMIT === "true",
      handler: (_req, res) => {
        return res.status(429).json({
          success: false,
          statusCode: 429,
          message: "Too many requests from this IP. Please try again later.",
          errors: [],
        });
      },
    }),
  );

  app.use(express.json({ limit: "16kb" }));
  app.use(express.urlencoded({ extended: true, limit: "16kb" }));
  app.use(cookieParser());

  app.get("/", (_req, res) => {
    res.status(200).json({
      success: true,
      message: "NexCart API is running",
    });
  });

  app.get("/api/v1/health", (_req, res) => {
    res.status(200).json({
      success: true,
      status: "healthy",
      timestamp: new Date().toISOString(),
    });
  });

  app.use("/api/v1/auth", authRoutes);

  app.use(notFoundMiddleware);
  app.use(errorMiddleware);

  return app;
}

const app = createApp();

export default app;
export { createApp };
