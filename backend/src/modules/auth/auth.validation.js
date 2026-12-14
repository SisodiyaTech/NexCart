import { z } from "zod";

function requiredString(label) {
  return z.string({
    error: (issue) =>
      issue.input === undefined
        ? `${label} is required`
        : `${label} must be a string`,
  });
}

const emailSchema = requiredString("Email")
  .trim()
  .email("Please provide a valid email address")
  .max(254, "Email address is too long")
  .transform((value) => value.toLowerCase());

const strongPasswordSchema = requiredString("Password")
  .min(8, "Password must be at least 8 characters long")
  .max(128, "Password must not exceed 128 characters")
  .regex(/[a-z]/, "Password must contain at least one lowercase letter")
  .regex(/[A-Z]/, "Password must contain at least one uppercase letter")
  .regex(/\d/, "Password must contain at least one number")
  .regex(
    /[^A-Za-z0-9]/,
    "Password must contain at least one special character",
  );

const registerSchema = z.object({
  body: z.object({
    fullname: requiredString("Full name")
      .trim()
      .min(2, "Full name must be at least 2 characters long")
      .max(100, "Full name must not exceed 100 characters"),
    email: emailSchema,
    password: strongPasswordSchema,
  }),
});

const loginSchema = z.object({
  body: z.object({
    email: emailSchema,
    password: requiredString("Password")
      .min(1, "Password is required")
      .max(128, "Password is too long"),
  }),
});

const verifyEmailSchema = z
  .object({
    body: z
      .object({
        token: z.string().trim().min(16, "Invalid verification token").optional(),
      })
      .optional(),
    query: z
      .object({
        token: z.string().trim().min(16, "Invalid verification token").optional(),
      })
      .optional(),
  })
  .refine((data) => Boolean(data.body?.token || data.query?.token), {
    message: "Verification token is required",
    path: ["token"],
  });

const resendVerificationSchema = z.object({
  body: z.object({
    email: emailSchema,
  }),
});

const googleIdTokenSchema = z.object({
  body: z
    .object({
      idToken: z.string().trim().min(20, "Invalid Google ID token").optional(),
      credential: z
        .string()
        .trim()
        .min(20, "Invalid Google credential")
        .optional(),
    })
    .refine((body) => Boolean(body.idToken || body.credential), {
      message: "Google idToken or credential is required",
      path: ["idToken"],
    }),
});

const refreshTokenSchema = z.object({
  body: z
    .object({
      refreshToken: z.string().trim().min(1).optional(),
    })
    .optional(),
});

const logoutSchema = z.object({
  body: z
    .object({
      refreshToken: z.string().trim().min(1).optional(),
      allDevices: z.boolean().optional(),
    })
    .optional(),
});

const forgotPasswordSchema = z.object({
  body: z.object({
    email: emailSchema,
  }),
});

const resetPasswordSchema = z.object({
  body: z.object({
    token: requiredString("Reset token")
      .trim()
      .min(16, "Invalid reset token"),
    newPassword: strongPasswordSchema,
  }),
});

const changePasswordSchema = z.object({
  body: z
    .object({
      currentPassword: z.string().min(1).max(128).optional(),
      newPassword: strongPasswordSchema,
    })
    .refine(
      (body) =>
        !body.currentPassword || body.currentPassword !== body.newPassword,
      {
        message: "New password must be different from current password",
        path: ["newPassword"],
      },
    ),
});

export {
  registerSchema,
  loginSchema,
  verifyEmailSchema,
  resendVerificationSchema,
  googleIdTokenSchema,
  refreshTokenSchema,
  logoutSchema,
  forgotPasswordSchema,
  resetPasswordSchema,
  changePasswordSchema,
};
