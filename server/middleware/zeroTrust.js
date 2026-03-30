export const zeroTrust = (req, res, next) => {
  if (!req.headers.authorization) {
    return res.status(401).json({ message: "Unauthorized" });
  }

  if (!req.headers["x-device-id"]) {
    return res.status(401).json({ message: "Missing device id" });
  }

  next();
};