import nodemailer from "nodemailer";

let cachedTransporter = null;
let overrideTransporter = null;

/**
 * Escapes HTML special characters to prevent injection inside email templates.
 */
function escapeHtml(value = "") {
  return String(value)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

/**
 * Allows automated tests to substitute a mock or capture transporter.
 */
function setMailTransporterForTesting(transporter) {
  overrideTransporter = transporter;
}

/**
 * Checks whether real SMTP credentials are configured in the environment.
 */
function isSmtpConfigured() {
  const hasAuth = Boolean(process.env.SMTP_USER && process.env.SMTP_PASS);
  const hasEndpoint = Boolean(process.env.SMTP_HOST || process.env.SMTP_SERVICE);
  return hasAuth && hasEndpoint;
}

/**
 * Returns a configured Nodemailer transporter (cached across requests).
 * Uses real SMTP when configured; falls back to Nodemailer jsonTransport in non-production.
 */
function getTransporter() {
  if (overrideTransporter) {
    return overrideTransporter;
  }

  if (cachedTransporter) {
    return cachedTransporter;
  }

  if (isSmtpConfigured()) {
    const port = Number(process.env.SMTP_PORT) || 587;
    const secure =
      process.env.SMTP_SECURE !== undefined
        ? process.env.SMTP_SECURE === "true"
        : port === 465;

    const transportConfig = {
      ...(process.env.SMTP_SERVICE
        ? { service: process.env.SMTP_SERVICE }
        : {
            host: process.env.SMTP_HOST,
            port,
            secure,
          }),
      auth: {
        user: process.env.SMTP_USER,
        pass: process.env.SMTP_PASS,
      },
      pool: true,
      maxConnections: 5,
      maxMessages: 100,
      connectionTimeout: 10000,
      greetingTimeout: 10000,
      socketTimeout: 15000,
    };

    cachedTransporter = nodemailer.createTransport(transportConfig);
    return cachedTransporter;
  }

  if (process.env.NODE_ENV === "production") {
    throw new Error(
      "SMTP configuration is incomplete. Set SMTP_HOST (or SMTP_SERVICE), SMTP_USER, and SMTP_PASS.",
    );
  }

  if (process.env.NODE_ENV !== "test") {
    console.warn(
      "[Mailer] SMTP credentials not configured; using Nodemailer jsonTransport fallback in non-production mode.",
    );
  }

  cachedTransporter = nodemailer.createTransport({ jsonTransport: true });
  return cachedTransporter;
}

/**
 * Verifies SMTP connectivity during startup without crashing the process if unavailable.
 */
async function verifyMailerConnection() {
  if (!isSmtpConfigured()) {
    return { configured: false, verified: false };
  }

  try {
    await getTransporter().verify();
    return { configured: true, verified: true };
  } catch (error) {
    console.error("[Mailer] SMTP verification failed:", error.message);
    return { configured: true, verified: false, error: error.message };
  }
}

function getDefaultFromAddress() {
  const fromEmail =
    process.env.MAIL_FROM_EMAIL ||
    process.env.SMTP_FROM ||
    process.env.SMTP_USER ||
    "no-reply@nexcart.local";
  const fromName = process.env.MAIL_FROM_NAME || "NexCart";

  return fromEmail.includes("<") ? fromEmail : `"${fromName}" <${fromEmail}>`;
}

/**
 * Renders a consistent, brand-aligned responsive HTML wrapper for transactional emails.
 */
function renderEmailLayout({ preheader, heading, bodyHtml, ctaLabel, ctaUrl, footerNote }) {
  const safePreheader = escapeHtml(preheader);
  const safeHeading = escapeHtml(heading);
  const safeCtaLabel = ctaLabel ? escapeHtml(ctaLabel) : "";
  const safeCtaUrl = ctaUrl ? escapeHtml(ctaUrl) : "";
  const safeFooterNote = escapeHtml(footerNote);

  const ctaSection =
    safeCtaLabel && safeCtaUrl
      ? `<div style="margin:28px 0;text-align:center;">
          <a href="${safeCtaUrl}" target="_blank" rel="noopener noreferrer"
             style="display:inline-block;padding:12px 26px;background-color:#111827;color:#ffffff;text-decoration:none;border-radius:8px;font-weight:600;font-size:15px;">
            ${safeCtaLabel}
          </a>
        </div>
        <p style="margin:0 0 12px;color:#6b7280;font-size:13px;line-height:1.5;word-break:break-all;">
          If the button does not work, copy and paste this URL into your browser:<br/>
          <a href="${safeCtaUrl}" style="color:#2563eb;">${safeCtaUrl}</a>
        </p>`
      : "";

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${safeHeading}</title>
</head>
<body style="margin:0;padding:0;background-color:#f3f4f6;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;">
  <span style="display:none;max-height:0;overflow:hidden;opacity:0;">${safePreheader}</span>
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background-color:#f3f4f6;padding:32px 16px;">
    <tr>
      <td align="center">
        <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:560px;background-color:#ffffff;border-radius:12px;overflow:hidden;border:1px solid #e5e7eb;">
          <tr>
            <td style="padding:24px 32px;background-color:#111827;color:#ffffff;">
              <h1 style="margin:0;font-size:20px;font-weight:700;letter-spacing:0.3px;">NexCart</h1>
            </td>
          </tr>
          <tr>
            <td style="padding:32px;color:#111827;font-size:15px;line-height:1.6;">
              <h2 style="margin:0 0 16px;font-size:20px;font-weight:600;color:#111827;">${safeHeading}</h2>
              ${bodyHtml}
              ${ctaSection}
              <hr style="border:none;border-top:1px solid #e5e7eb;margin:28px 0 16px;" />
              <p style="margin:0;color:#6b7280;font-size:12px;line-height:1.5;">${safeFooterNote}</p>
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>`;
}

async function sendEmail({ to, subject, text, html }) {
  const transporter = getTransporter();

  const info = await transporter.sendMail({
    from: getDefaultFromAddress(),
    to,
    subject,
    text,
    html,
  });

  if (process.env.NODE_ENV === "development" && !isSmtpConfigured()) {
    console.info(`[Mailer][dev-fallback] Dispatched email to ${to}: ${subject}`);
  }

  return info;
}

async function sendVerificationEmail({
  to,
  fullname,
  verificationUrl,
  expiresInLabel = "24 hours",
}) {
  const safeName = escapeHtml(fullname || "there");
  const safeExpiry = escapeHtml(expiresInLabel);

  const html = renderEmailLayout({
    preheader: "Verify your NexCart email address to activate your account.",
    heading: "Verify your email address",
    bodyHtml: `
      <p style="margin:0 0 14px;">Hi ${safeName},</p>
      <p style="margin:0 0 14px;">Thanks for creating a NexCart account. Please confirm your email address so you can sign in and access your account securely.</p>
      <p style="margin:0 0 14px;color:#4b5563;">This verification link will expire in <strong>${safeExpiry}</strong>.</p>
    `,
    ctaLabel: "Verify Email Address",
    ctaUrl: verificationUrl,
    footerNote:
      "If you did not create a NexCart account, you can safely ignore this email.",
  });

  const text = [
    `Hi ${fullname || "there"},`,
    "",
    "Thanks for creating a NexCart account.",
    `Verify your email address by visiting: ${verificationUrl}`,
    `This link expires in ${expiresInLabel}.`,
    "",
    "If you did not create this account, you can ignore this email.",
  ].join("\n");

  return sendEmail({
    to,
    subject: "Verify your NexCart email address",
    text,
    html,
  });
}

async function sendPasswordResetEmail({
  to,
  fullname,
  resetUrl,
  expiresInLabel = "15 minutes",
}) {
  const safeName = escapeHtml(fullname || "there");
  const safeExpiry = escapeHtml(expiresInLabel);

  const html = renderEmailLayout({
    preheader: "Reset your NexCart account password.",
    heading: "Reset your password",
    bodyHtml: `
      <p style="margin:0 0 14px;">Hi ${safeName},</p>
      <p style="margin:0 0 14px;">We received a request to reset the password for your NexCart account.</p>
      <p style="margin:0 0 14px;color:#4b5563;">This reset link will expire in <strong>${safeExpiry}</strong>. For your security, existing active sessions will be signed out once your password changes.</p>
    `,
    ctaLabel: "Reset Password",
    ctaUrl: resetUrl,
    footerNote:
      "If you did not request a password reset, please ignore this email or contact support if you have concerns.",
  });

  const text = [
    `Hi ${fullname || "there"},`,
    "",
    "We received a request to reset your NexCart password.",
    `Reset your password by visiting: ${resetUrl}`,
    `This link expires in ${expiresInLabel}.`,
    "",
    "If you did not request this, you can safely ignore this email.",
  ].join("\n");

  return sendEmail({
    to,
    subject: "Reset your NexCart password",
    text,
    html,
  });
}

async function sendPasswordChangedEmail({ to, fullname }) {
  const safeName = escapeHtml(fullname || "there");

  const html = renderEmailLayout({
    preheader: "Your NexCart account password was changed.",
    heading: "Your password was updated",
    bodyHtml: `
      <p style="margin:0 0 14px;">Hi ${safeName},</p>
      <p style="margin:0 0 14px;">This is a confirmation that your NexCart account password was recently changed.</p>
      <p style="margin:0 0 14px;color:#4b5563;">If you made this change, no further action is needed. If you did not authorize this change, please reset your password immediately.</p>
    `,
    footerNote: "NexCart Account Security Notification",
  });

  const text = [
    `Hi ${fullname || "there"},`,
    "",
    "Your NexCart account password was recently updated.",
    "If you did not authorize this change, reset your password immediately.",
  ].join("\n");

  return sendEmail({
    to,
    subject: "Security alert: Your NexCart password changed",
    text,
    html,
  });
}

export {
  isSmtpConfigured,
  verifyMailerConnection,
  sendEmail,
  sendVerificationEmail,
  sendPasswordResetEmail,
  sendPasswordChangedEmail,
  setMailTransporterForTesting,
};
