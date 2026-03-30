import geoip from "geoip-lite"

export const calculateRisk = ({ user, req }) => {

  let risk = 0
  const geo = geoip.lookup(req.ip)
  const location = geo ? `${geo.country}-${geo.city}` : null

  const deviceHash = `${req.headers["user-agent"]}-${req.ip}`

  if (user.lastKnownIp && user.lastKnownIp !== req.ip) {
    risk += 30
  }

  if (user.lastKnownLocation && user.lastKnownLocation !== location) {
    risk += 40
  }

  if (user.lastDeviceHash && user.lastDeviceHash !== deviceHash) {
    risk += 50
  }

  return { risk, location, deviceHash }
}