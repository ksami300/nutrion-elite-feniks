import prisma from "../../prisma/client.js";

export const detectAnomaly = async (user, ip, device, country) => {
  let suspicious = false;

  if (user.lastLoginIp && user.lastLoginIp !== ip) {
    suspicious = true;
  }

  if (user.lastLoginCountry && user.lastLoginCountry !== country) {
    suspicious = true;
  }

  if (user.lastDevice && user.lastDevice !== device) {
    suspicious = true;
  }

  if (suspicious) {
    await prisma.securityLog.create({
      data: {
        userId: user.id,
        type: "ANOMALY_DETECTED",
        ip,
        device,
      },
    });

    await prisma.user.update({
      where: { id: user.id },
      data: {
        isLocked: true,
        lockUntil: new Date(Date.now() + 60 * 60 * 1000),
      },
    });

    return true;
  }

  return false;
};
await prisma.refreshToken.deleteMany({
  where: { userId: user.id },
});