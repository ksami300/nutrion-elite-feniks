import express from "express";
import prisma from "../config/prisma.js";
import verifyToken from "../middleware/verifyToken.js";
import requireRole from "../middleware/requireRole.js";

const router = express.Router();

router.post(
  "/block",
  verifyToken,
  requireRole("ADMIN"),
  async (req, res) => {
    const { ip, reason } = req.body;

    const blocked = await prisma.blockedIP.create({
      data: {
        ipAddress: ip,
        reason,
      },
    });

    res.json(blocked);
  }
);

export default router;