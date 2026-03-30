export const getDeviceFingerprint = (req) => {
  return {
    userAgent: req.headers["user-agent"],
    ip: req.ip,
    language: req.headers["accept-language"],
  };
};