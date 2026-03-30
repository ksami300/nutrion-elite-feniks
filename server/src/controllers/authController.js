import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import speakeasy from "speakeasy";
import QRCode from "qrcode";
import crypto from "crypto";
import { PrismaClient } from "@prisma/client";

const prisma = new PrismaClient();

/* ===========================
   UTIL FUNCTIONS
=========================== */

const hashToken = (token) =>
  crypto.createHash("sha256").update(token).digest("hex");

const generateAccessToken = (user) =>
  jwt.sign(
    { userId: user.id, role: user.role },
    process.env.JWT_SECRET,
    { expiresIn: "15m" }
  );

const generateRefreshToken = (user) =>
  jwt.sign(
    { userId: user.id },
    process.env.JWT_REFRESH_SECRET,
    { expiresIn: "7d" }
  );

const logSecurityEvent = async (data) => {
  try {
    await prisma.securityLog.create({ data });
  } catch (err) {
    console.error("SecurityLog error:", err);
  }
};

/* ===========================
   REGISTER
=========================== */

export const register = async (req, res) => {
  try {
    const { email, password } = req.body;

    const existingUser = await prisma.user.findUnique({
      where: { email },
    });

    if (existingUser)
      return res.status(400).json({ message: "User already exists" });

    const hashedPassword = await bcrypt.hash(password, 12);

    const user = await prisma.user.create({
      data: {
        email,
        password: hashedPassword,
      },
    });

    await logSecurityEvent({
      userId: user.id,
      type: "REGISTER_SUCCESS",
      ip: req.ip,
      device: req.headers["user-agent"],
    });

    res.status(201).json({ message: "User created" });
  } catch (err) {
    res.status(500).json({ message: "Register failed" });
  }
};

/* ===========================
   LOGIN
=========================== */

export const login = async (req, res) => {
  try {
    const { email, password, token } = req.body;

    const user = await prisma.user.findUnique({
      where: { email },
    });

    if (!user)
      return res.status(400).json({ message: "Invalid credentials" });

    if (user.lockUntil && user.lockUntil > new Date()) {
      return res.status(403).json({
        message: "Account locked. Try later.",
      });
    }

    const validPassword = await bcrypt.compare(
      password,
      user.password
    );

    if (!validPassword) {
      await prisma.user.update({
        where: { id: user.id },
        data: {
          loginAttempts: { increment: 1 },
        },
      });

      if (user.loginAttempts + 1 >= 5) {
        await prisma.user.update({
          where: { id: user.id },
          data: {
            lockUntil: new Date(Date.now() + 15 * 60 * 1000),
            loginAttempts: 0,
          },
        });
      }

      return res.status(400).json({ message: "Invalid credentials" });
    }

    // 2FA check
    if (user.twoFAEnabled) {
      if (!token)
        return res.status(401).json({ message: "2FA required" });

      const verified = speakeasy.totp.verify({
        secret: user.twoFASecret,
        encoding: "base32",
        token,
      });

      if (!verified)
        return res.status(401).json({ message: "Invalid 2FA token" });
    }

    await prisma.user.update({
      where: { id: user.id },
      data: {
        loginAttempts: 0,
        lockUntil: null,
        lastLogin: new Date(),
      },
    });

    const accessToken = generateAccessToken(user);
    const refreshToken = generateRefreshToken(user);

    await prisma.session.create({
      data: {
        userId: user.id,
        refreshTokenHash: hashToken(refreshToken),
        ip: req.ip,
        userAgent: req.headers["user-agent"],
        expiresAt: new Date(
          Date.now() + 7 * 24 * 60 * 60 * 1000
        ),
      },
    });

    res.cookie("refreshToken", refreshToken, {
      httpOnly: true,
      secure: true,
      sameSite: "strict",
    });

    await logSecurityEvent({
      userId: user.id,
      type: "LOGIN_SUCCESS",
      ip: req.ip,
      device: req.headers["user-agent"],
    });

    res.json({ accessToken });
  } catch (err) {
    res.status(500).json({ message: "Login failed" });
  }
};

/* ===========================
   REFRESH TOKEN
=========================== */

export const refresh = async (req, res) => {
  try {
    const token = req.cookies.refreshToken;
    if (!token)
      return res.status(401).json({ message: "No token" });

    const decoded = jwt.verify(
      token,
      process.env.JWT_REFRESH_SECRET
    );

    const session = await prisma.session.findFirst({
      where: {
        userId: decoded.userId,
        refreshTokenHash: hashToken(token),
        isRevoked: false,
      },
    });

    if (!session)
      return res.status(403).json({ message: "Invalid session" });

    if (session.expiresAt < new Date())
      return res.status(403).json({ message: "Expired session" });

    const user = await prisma.user.findUnique({
      where: { id: decoded.userId },
    });

    const newAccessToken = generateAccessToken(user);
    const newRefreshToken = generateRefreshToken(user);

    await prisma.session.update({
      where: { id: session.id },
      data: {
        refreshTokenHash: hashToken(newRefreshToken),
        expiresAt: new Date(
          Date.now() + 7 * 24 * 60 * 60 * 1000
        ),
      },
    });

    res.cookie("refreshToken", newRefreshToken, {
      httpOnly: true,
      secure: true,
      sameSite: "strict",
    });

    res.json({ accessToken: newAccessToken });
  } catch (err) {
    res.status(403).json({ message: "Refresh failed" });
  }
};

/* ===========================
   LOGOUT (single device)
=========================== */

export const logout = async (req, res) => {
  try {
    const token = req.cookies.refreshToken;
    if (!token)
      return res.json({ message: "Logged out" });

    const decoded = jwt.verify(
      token,
      process.env.JWT_REFRESH_SECRET
    );

    await prisma.session.updateMany({
      where: {
        userId: decoded.userId,
        refreshTokenHash: hashToken(token),
      },
      data: { isRevoked: true },
    });

    res.clearCookie("refreshToken");
    res.json({ message: "Session revoked" });
  } catch {
    res.json({ message: "Logout complete" });
  }
};

/* ===========================
   LOGOUT ALL DEVICES
=========================== */

export const logoutAll = async (req, res) => {
  try {
    await prisma.session.updateMany({
      where: {
        userId: req.user.id || req.user.userId,
      }
      data: { isRevoked: true },
    });

    res.clearCookie("refreshToken");
    res.json({ message: "All sessions revoked" });
  } catch {
    res.status(500).json({ message: "Failed" });
  }
};

/* ===========================
   2FA SETUP
=========================== */

export const setup2FA = async (req, res) => {
  const secret = speakeasy.generateSecret({
    length: 20,
  });

  await prisma.user.update({
    where: { id: req.user.id || req.user.userId },
    data: { twoFASecret: secret.base32 },
  });

  const qr = await QRCode.toDataURL(secret.otpauth_url);

  res.json({ qr });
};

export const verify2FA = async (req, res) => {
  const { token } = req.body;

  const user = await prisma.user.findUnique({
    where: { id: req.user.id || req.user.userId },
  });

  const verified = speakeasy.totp.verify({
    secret: user.twoFASecret,
    encoding: "base32",
    token,
  });

  if (!verified)
    return res.status(400).json({ message: "Invalid token" });

  await prisma.user.update({
    where: { id: user.id },
    data: { is2FAEnabled: true },
  });

  res.json({ message: "2FA enabled" });
};