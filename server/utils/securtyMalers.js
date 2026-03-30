import nodemailer from "nodemailer";

const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: 587,
  secure: false,
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASS,
  },
});

export const sendSecurityAlert = async (to, subject, text) => {
  await transporter.sendMail({
    from: `"Security Team" <${process.env.SMTP_USER}>`,
    to,
    subject,
    text,
  });
};