import cron from "node-cron";
import prisma from "../config/prisma.js";

/*
========================================
AUTO UNLOCK ACCOUNTS
========================================
*/
const autoUnlockAccounts = async () => {
  await prisma.user.updateMany({
    where: {
      isLocked: true,
      lockUntil: { lt: new Date() },
    },
    data: {
      isLocked: false,
      loginAttempts: 0,
      lockUntil: null,
    },
  });
};

/*
========================================
DELETE EXPIRED TOKENS
========================================
*/
const deleteExpiredTokens = async () => {
  await prisma.refreshToken.deleteMany({
    where: {
      expiresAt: { lt: new Date() },
    },
  });
};

/*
========================================
HIGH RISK ALERT MONITOR
========================================
*/
const monitorHighRisk = async () => {
  const count = await prisma.securityLog.count({
    where: {
      riskScore: { gte: 80 },
      createdAt: {
        gte: new Date(Date.now() - 10 * 60 * 1000),
      },
    },
  });

  if (count > 20) {
    if (process.env.NODE_ENV !== "production") {
      console.log("🚨 High risk spike detected!");
    }
  }
};

/*
========================================
CRON SCHEDULE
========================================
*/
export const startSecurityJobs = () => {
  cron.schedule("*/5 * * * *", autoUnlockAccounts);
  cron.schedule("*/10 * * * *", deleteExpiredTokens);
  cron.schedule("*/2 * * * *", monitorHighRisk);
};