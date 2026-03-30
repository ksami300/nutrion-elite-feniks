import jwt from "jsonwebtoken";
import { v4 as uuidv4 } from "uuid";

export const generateAccessToken = (user) => {
  const sessionId = uuidv4();

  return {
    token: jwt.sign(
      {
        userId: user.id,
        role: user.role,
        tokenVersion: user.tokenVersion,
        sessionId,
      },
      process.env.JWT_SECRET,
      { expiresIn: "15m" }
    ),
    sessionId,
  };
};