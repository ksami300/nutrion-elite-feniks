import express from "express";
import {
  register,
  login,
  refresh,
  logout,
  logoutAll,
  setup2FA,
  verify2FA,
} from "../src/controllers/authController.js";
import { protect } from "../middleware/authMiddleware.js";

const router = express.Router();

router.post("/register", register);
router.post("/login", login);
router.post("/refresh", refresh);
router.post("/logout", logout);
router.post("/logout-all", protect, logoutAll);
router.post("/2fa/setup", protect, setup2FA);
router.post("/2fa/verify", protect, verify2FA);

export default router;