import nodemailer from "nodemailer"

const transporter = nodemailer.createTransport({
  service: "gmail",
  auth: {
    user: process.env.ALERT_EMAIL,
    pass: process.env.ALERT_EMAIL_PASSWORD,
  },
})

export const sendSecurityAlert = async (to, ip, location) => {
  await transporter.sendMail({
    from: process.env.ALERT_EMAIL,
    to,
    subject: "⚠ Suspicious Login Detected",
    html: `
      <h2>Security Alert</h2>
      <p>We detected a login from:</p>
      <p><strong>IP:</strong> ${ip}</p>
      <p><strong>Location:</strong> ${location}</p>
      <p>If this wasn't you, secure your account immediately.</p>
    `,
  })
}