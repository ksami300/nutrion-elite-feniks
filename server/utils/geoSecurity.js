import geoip from "geoip-lite";

export const detectGeoAnomaly = (ip, previousCountry) => {
  const geo = geoip.lookup(ip);

  if (!geo) return { suspicious: false };

  if (previousCountry && geo.country !== previousCountry) {
    return {
      suspicious: true,
      country: geo.country,
    };
  }

  return {
    suspicious: false,
    country: geo.country,
  };
};