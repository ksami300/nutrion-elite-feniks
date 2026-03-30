/**
 * Role-based authorization middleware
 */
export const roleGuard = (requiredRole) => {
  return (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({ message: "Unauthorized" });
    }

    if (req.user.role !== requiredRole) {
      return res.status(403).json({ message: "Forbidden - insufficient role" });
    }

    next();
  };
};