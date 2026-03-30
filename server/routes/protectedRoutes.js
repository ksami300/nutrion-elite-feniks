import express from "express";
import { verifyToken, requireRole } from "../middleware/authMiddleware.js";

const router = express.Router();

/* ==============================
   BASIC PROTECTED ROUTE
============================== */

router.get("/profile", verifyToken, (req, res) => {
  res.json({
    message: "This is a protected profile route",
    user: req.user,
  });
});

/* ==============================
   ADMIN ONLY ROUTE
============================== */

router.get("/admin", verifyToken, requireRole("ADMIN"), (req, res) => {
  res.json({
    message: "Welcome Admin 👑",
  });
});

export default router;
