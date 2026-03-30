import { redis } from "../../server.js";

export const ipBanCheck = async (req, res, next) => {
  const banned = await redis.get(`banned:${req.ip}`);

  if (banned) {
    return res.status(403).json({
      message: "Your IP has been temporarily banned.",
    });
  }

  next();
};

export const banIP = async (ip, seconds = 900) => {
  await redis.set(`banned:${ip}`, "1", { EX: seconds });
};