# NexCart

Full-stack e-commerce web application built with an Express 5 / MongoDB backend and a React 19 / Vite / Tailwind CSS v4 frontend.

## Project Structure

- `backend/` — Express 5 REST API, Mongoose models, Zod validation, JWT authentication with refresh token rotation, Google OAuth 2.0, and Nodemailer email verification
- `frontend/` — React + Vite + Tailwind CSS v4 client application

## Getting Started

### 1. Backend Setup

```bash
cd backend
npm install
```

Copy `backend/.env.example` to `backend/.env` and configure your database, JWT secrets, SMTP credentials, and Google OAuth settings (`PORT` defaults to `5000`, `CLIENT_URL` defaults to `http://localhost:5173`).

Run the backend:

```bash
npm run dev    # Start development server with nodemon
npm start      # Start production server
npm test       # Run backend unit tests (node --test tests/*.test.js)
```

### 2. Frontend Setup

```bash
cd frontend
npm install
npm run dev    # Start Vite dev server
npm run build  # Build production bundle
npm run lint   # Run oxlint checks
```

## API Overview

- `GET /` — API running check
- `GET /api/v1/health` — Service health status

### Authentication (`/api/v1/auth`)

- `POST /register` — Register a new user and send verification email
- `GET|POST /verify-email` — Verify account email token
- `POST /resend-verification` — Resend email verification link
- `POST /login` — Sign in with email/password and issue access/refresh tokens
- `POST /google` — Authenticate using a Google ID token
- `GET /google` & `GET /google/callback` — Google OAuth 2.0 redirect flow
- `POST /refresh-token` — Rotate refresh token and issue a new access token
- `POST /forgot-password` & `POST /reset-password` — Email-based password reset flow
- `POST|PATCH /change-password` — Update password for an authenticated user
- `POST /logout` — Revoke current session tokens
- `GET /me` — Fetch the authenticated user profile
