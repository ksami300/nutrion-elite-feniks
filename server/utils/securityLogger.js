import { PrismaClient } from "@prisma/client";
import { redis } from "../../server.js";

const prisma = new PrismaClient();

/**
 * Enterprise Security Event Logger
 */
export const logSecurityEvent = async ({
  type,
  userId = null,
  ip = null,
  message,
  metadata = {},
}) => {
  try {
    const event = await prisma.securityEvent.create({
      data: {
        type,
        userId,
        ip,
        message,
        metadata,
      },
    });

    // 🔥 Redis publish (real-time)
    await redis.publish("security_events", JSON.stringify(event));

    return event;
  } catch (err) {
    console.error("Security log error:", err);
  }
};