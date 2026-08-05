# IOC Workbench — Frontend

Next.js (App Router) + TypeScript + Tailwind CSS UI for the IOC workbench.

## Stack
Next.js 15 · React 19 · TypeScript · Tailwind CSS v4

## Setup

```bash
cd frontend
npm install
cp .env.local.example .env.local   # set NEXT_PUBLIC_API_URL to the backend URL
npm run dev
```

App runs at http://localhost:3000 and talks to the FastAPI backend at `NEXT_PUBLIC_API_URL`.

## Structure
- `src/app/login`, `src/app/register` — public auth pages
- `src/app/(app)` — authenticated shell (navbar + route guard) wrapping `dashboard`, `iocs`, `cases`
- `src/lib/api.ts` — typed fetch client for the JWT backend
- `src/lib/auth.tsx` — `AuthProvider` / `useAuth` (token in `localStorage`, hydrates user via `/auth/me`)
- `src/components` — shared UI (`Button`, `TextField`, `Navbar`)

## Auth flow
Login/register call the backend, store the JWT in `localStorage`, and load the current user. The `(app)` layout redirects unauthenticated users to `/login`.
