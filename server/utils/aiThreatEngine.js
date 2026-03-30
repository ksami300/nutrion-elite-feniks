import geoip from "geoip-lite";
import { redis } from "../../server.js";

export const calculateRiskScore = async (req, user) => {
  let score = 0;

  const ip = req.ip;
  const ua = req.headers["user-agent"] || "";

  const geo = geoip.lookup(ip);
  const country = geo?.country || "UNKNOWN";

  /* 1. Country mismatch */
  if (user.lastCountry && user.lastCountry !== country) {
    score += 40;
  }

  /* 2. Suspicious hours (00–05) */
  const hour = new Date().getHours();
  if (hour >= 0 && hour <= 5) {
    score += 15;
  }

  /* 3. New device fingerprint */
  const deviceKey = `device:${user.id}:${ua}`;
  const knownDevice = await redis.get(deviceKey);

  if (!knownDevice) {
    score += 20;
    await redis.set(deviceKey, "1", { EX: 60 * 60 * 24 * 30 });
  }

  /* 4. IP reputation memory */
  const failedKey = `fail:${ip}`;
  const fails = await redis.get(failedKey);
  if (fails && parseInt(fails) > 3) {
    score += 25;
  }

  return {
    score,
    country,
  };
};