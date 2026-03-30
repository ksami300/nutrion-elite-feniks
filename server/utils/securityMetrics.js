import prisma from "../config/prisma.js";
import redis from "../config/redis.js";

export const getSecurityMetrics = async () => {
  const today = new Date();
  today.setHours(0, 0, 0, 0);

  const cacheKey = "security:metrics";

  const cached = await redis.get(cacheKey);
  if (cached) return JSON.parse(cached);

  const [
    loginAttemptsToday,
    failedLogins,
    highRiskLogins,
    lockedAccounts,
    activeSessions,
  ] = await Promise.all([
    prisma.securityLog.count({
      where: {
        type: "LOGIN_SUCCESS",
        createdAt: { gte: today },
      },
    }),

    prisma.securityLog.count({
      where: {
        type: "LOGIN_FAILED",
        createdAt: { gte: today },
      },
    }),

    prisma.securityLog.count({
      where: {
        riskScore: { gte: 70 },
        createdAt: { gte: today },
      },
    }),

    prisma.user.count({
      where: {
        isLocked: true,
      },
    }),

    prisma.refreshToken.count({
      where: {
        expiresAt: { gt: new Date() },
      },
    }),
  ]);

  const metrics = {
    loginAttemptsToday,
    failedLogins,
    highRiskLogins,
    lockedAccounts,
    activeSessions,
  };

  await redis.set(cacheKey, JSON.stringify(metrics), { EX: 30 });

  return metrics;
};