import axios from "axios";
import prisma from "../config/prisma.js";
import redis from "../config/redis.js";

const API_KEY = process.env.IP_THREAT_API_KEY;
const API_URL = process.env.IP_THREAT_API_URL;

export const checkIPReputation = async (ip) => {
  if (!ip || ip === "::1") return { riskScore: 0 };

  const cacheKey = `threat:${ip}`;

  const cached = await redis.get(cacheKey);
  if (cached) return JSON.parse(cached);

  const existing = await prisma.threatIP.findUnique({
    where: { ipAddress: ip },
  });

  if (existing) {
    await redis.set(cacheKey, JSON.stringify(existing), { EX: 300 });
    return existing;
  }

  try {
    const response = await axios.get(API_URL, {
      headers: {
        Key: API_KEY,
        Accept: "application/json",
      },
      params: {
        ipAddress: ip,
        maxAgeInDays: 90,
      },
    });

    const data = response.data.data;

    const riskScore = data.abuseConfidenceScore || 0;
    const country = data.countryCode || null;

    const isBlocked = riskScore >= 85;

    const saved = await prisma.threatIP.create({
      data: {
        ipAddress: ip,
        riskScore,
        country,
        isBlocked,
        source: "AbuseIPDB",
      },
    });

    if (isBlocked) {
      await prisma.blockedIP.upsert({
        where: { ipAddress: ip },
        update: {},
        create: {
          ipAddress: ip,
          reason: "High threat score",
        },
      });
    }

    await redis.set(cacheKey, JSON.stringify(saved), { EX: 300 });

    return saved;
  } catch (err) {
    console.error("Threat API error:", err.message);
    return { riskScore: 0 };
  }
};