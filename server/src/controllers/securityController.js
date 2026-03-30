import prisma from "../../prisma/client.js";

/*
========================================
SECURITY DASHBOARD OVERVIEW
========================================
*/
export const getSecurityOverview = async (req, res) => {
  try {
    const logs = await prisma.securityLog.findMany({
      orderBy: { createdAt: "desc" },
      take: 50,
    });

    const lockedUsers = await prisma.user.findMany({
      where: { isLocked: true },
      select: { id: true, email: true, lockUntil: true },
    });

    const activeSessions = await prisma.refreshToken.count();

    res.json({
      recentLogs: logs,
      lockedUsers,
      activeSessions,
    });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Dashboard error" });
  }
};

/*
========================================
5️⃣ FORCE UNLOCK USER
========================================
*/
export const unlockUser = async (req, res) => {
  const { userId } = req.params;

  try {
    await prisma.user.update({
      where: { id: userId },
      data: {
        isLocked: false,
        lockUntil: null,
        loginAttempts: 0,
      },
    });

    res.json({ message: "User unlocked successfully" });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Unlock failed" });
  }
};

/*
========================================
6️⃣ FORCE GLOBAL LOGOUT USER
========================================
*/
export const forceLogoutUser = async (req, res) => {
  const { userId } = req.params;

  try {
    // invalidate all access tokens
    await prisma.user.update({
      where: { id: userId },
      data: {
        sessionVersion: { increment: 1 },
      },
    });

    // delete all refresh tokens
    await prisma.refreshToken.deleteMany({
      where: { userId },
    });

    res.json({ message: "All sessions terminated successfully" });
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: "Force logout failed" });
  }
};