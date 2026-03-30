import jwt from "jsonwebtoken";
import prisma from "../config/prisma.js";
import redis from "../config/redis.js";

const verifyToken = async (req, res, next) => {
  try {
    const authHeader = req.headers.authorization;
    if (!authHeader)
      return res.status(401).json({ message: "No token" });

    const token = authHeader.split(" ")[1];

    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    const user = await prisma.user.findUnique({
      where: { id: decoded.userId },
    });

    if (!user)
      return res.status(401).json({ message: "Invalid user" });

    if (user.tokenVersion !== decoded.tokenVersion) {
      return res.status(401).json({
        message: "Session invalidated",
      });
    }

    const sessionKey = `session:${user.id}:${decoded.sessionId}`;

    const session = await redis.get(sessionKey);

    if (!session) {
      return res.status(401).json({
        message: "Session expired or invalidated",
      });
    }

    req.user = decoded;

    next();
  } catch (err) {
    return res.status(401).json({ message: "Unauthorized" });
  }
};

export default verifyToken;