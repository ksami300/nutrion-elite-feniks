import express from "express";
import { getSecurityMetrics } from "../utils/securityMetrics.js";
import verifyToken from "../middleware/verifyToken.js";
import requireRole from "../middleware/requireRole.js";

const router = express.Router();

router.get(
  "/metrics",
  verifyToken,
  requireRole("ADMIN"),
  async (req, res) => {
    const metrics = await getSecurityMetrics();
    res.json(metrics);
  }
);

export default router;