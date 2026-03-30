import { redis } from "../../server.js";

/**
 * Distributed Rate Limiter (Redis based)
 */
export const rateLimiter = (options) => {
  const {
    windowSec = 60,
    max = 5,
    prefix = "rate",
  } = options;

  return async (req, res, next) => {
    const key = `${prefix}:${req.ip}`;

    const requests = await redis.incr(key);

    if (requests === 1) {
      await redis.expire(key, windowSec);
    }

    if (requests > max) {
      return res.status(429).json({
        message: "Too many requests. Try again later.",
      });
    }

    next();
  };
};