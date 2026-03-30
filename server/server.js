import dotenv from "dotenv"
dotenv.config()

import express from "express"
import https from "https"
import fs from "fs"
import cors from "cors"
import helmet from "helmet"
import rateLimit from "express-rate-limit"
import cookieParser from "cookie-parser"
import { createClient } from "redis"
import { WebSocketServer } from "ws"
import jwt from "jsonwebtoken"
import { PrismaClient } from "@prisma/client"
import { rateLimiter } from "./middleware/rateLimiter.js";
import { ipBanCheck } from "./middleware/ipBan.js";



/* ================= APP INIT ================= */

const app = express()

app.set("trust proxy", 1)

app.use("/api/auth/login",
  rateLimiter({ windowSec: 60, max: 5, prefix: "login" })
);
/* ================= SECURITY MIDDLEWARE ================= */

app.use(helmet());
app.use(ipBanCheck);
app.use(rateLimiter({ windowSec: 60, max: 100, prefix: "global" }));
app.use(cors());
app.use(express.json());

/* ================= REDIS ================= */

export const redis = createClient({
  url: process.env.REDIS_URL,
})

redis.on("error", (err) => {
  console.error("Redis error:", err)
})

await redis.connect()
if (process.env.NODE_ENV !== "production") {
  console.log("✅ Redis connected")
}

// 🔥 Redis subscriber for security events
const subscriber = redis.duplicate();

await subscriber.connect();

subscriber.subscribe("security_events", (message) => {
  const event = JSON.parse(message);
  broadcastSecurityEvent(event);
});
/* ================= ROUTES ================= */

import authRoutes from "./routes/authRoutes.js";
import securityRoutes from "./routes/securityRoutes.js";
import threatRoutes from "./routes/threatRoutes.js";
import ipGuard from "./middleware/ipGuard.js";
import { startSecurityJobs } from "./utils/securityJob.js";

startSecurityJobs();

app.use(ipGuard);

app.use("/api/auth", authRoutes);
app.use("/api/security", securityRoutes);
app.use("/api/threat", threatRoutes);

/* ================= GLOBAL ERROR HANDLER ================= */

app.use((err, req, res, next) => {
  console.error(err.stack)

  res.status(err.status || 500).json({
    success: false,
    message: err.message || "Internal Server Error",
  })
})
/* ================= HTTPS SERVER ================= */

let server;
try {
  const httpsOptions = {
    key: fs.readFileSync("./ssl/server.key"),
    cert: fs.readFileSync("./ssl/server.cert"),
  };

  server = https.createServer(httpsOptions, app);

  server.listen(5000, () => {
    if (process.env.NODE_ENV !== "production") {
      console.log("🔥 SECURE SERVER RUNNING https://localhost:5000");
    }
  });
} catch (err) {
  console.warn("⚠️ HTTPS cert not available; falling back to HTTP", err.message);
  server = app.listen(5000, () => {
    if (process.env.NODE_ENV !== "production") {
      console.log("🔥 HTTP SERVER RUNNING http://localhost:5000");
    }
  });
}

/* ================= WEBSOCKET (SECURITY STREAM) ================= */

const prisma = new PrismaClient()

const wss = new WebSocketServer({ server })

wss.on("connection", async (ws, req) => {
  try {
    const token = req.url.split("token=")[1]

    if (!token) {
      ws.close()
      return
    }

    const decoded = jwt.verify(token, process.env.JWT_SECRET)

    const user = await prisma.user.findUnique({
      where: { id: decoded.id },
    })

    if (!user || user.role !== "admin") {
      ws.close()
      return
    }

    ws.user = user

    ws.send(JSON.stringify({
      message: "Authenticated Security Stream",
    }))

  } catch (err) {
    ws.close()
  }
})