import jwt from "jsonwebtoken";
import { redis } from "../../server.js";
import { PrismaClient } from "@prisma/client";

const prisma = new PrismaClient();

/**
 * VERIFY ACCESS TOKEN
 * - Proverava JWT
 * - Proverava da li je token blacklistovan u Redis-u
 * - Ubacuje user u req.user
 */
export const verifyToken = async (req, res, next) => {
  try {
    const authHeader = req.headers.authorization;

    if (!authHeader || !authHeader.startsWith("Bearer ")) {
      return res.status(401).json({ message: "No token provided" });
    }

    const token = authHeader.split(" ")[1];

    // 🔥 1. Redis Blacklist check
    const isBlacklisted = await redis.get(`bl_${token}`);
    if (isBlacklisted) {
      return res.status(401).json({ message: "Token blacklisted" });
    }

    // 🔥 2. Verify JWT
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    // 🔥 3. Provera user-a u bazi (Zero Trust)
    const user = await prisma.user.findUnique({
      where: { id: decoded.userId || decoded.id },
    });

    if (!user) {
      return res.status(401).json({ message: "User not found" });
    }

    // 🔥 4. Account lock check
    if (user.lockUntil && user.lockUntil > new Date()) {
      return res.status(403).json({ message: "Account locked" });
    }

    req.user = user;

    next();
  } catch (error) {
    return res.status(401).json({ message: "Invalid token" });
  }
};

export const protect = verifyToken;