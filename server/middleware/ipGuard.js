import { redis } from "../../server.js"

export default async function ipGuard(req, res, next) {

  const ip = req.ip

  const blacklisted = await redis.get(`blacklist:${ip}`)

  if (blacklisted) {
    return res.status(403).json({
      message: "IP blocked by security system",
    })
  }

  next()
}