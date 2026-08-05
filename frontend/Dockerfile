# syntax=docker/dockerfile:1
FROM node:22-alpine AS deps
WORKDIR /app
# Trust a corporate TLS-inspection root CA (e.g. Zscaler); Node honors NODE_EXTRA_CA_CERTS directly.
COPY certs/zscaler-root.crt /usr/local/share/ca-certificates/zscaler-root.crt
ENV NODE_EXTRA_CA_CERTS=/usr/local/share/ca-certificates/zscaler-root.crt
COPY package.json package-lock.json ./
RUN npm ci

FROM node:22-alpine AS build
WORKDIR /app
COPY certs/zscaler-root.crt /usr/local/share/ca-certificates/zscaler-root.crt
ENV NODE_EXTRA_CA_CERTS=/usr/local/share/ca-certificates/zscaler-root.crt
COPY --from=deps /app/node_modules ./node_modules
COPY . .
# NEXT_PUBLIC_* values are baked at build time. Leave empty for same-origin (Dokploy).
ARG NEXT_PUBLIC_API_URL=
ENV NEXT_PUBLIC_API_URL=$NEXT_PUBLIC_API_URL
ARG NEXT_PUBLIC_NORNOPS_EDITION=self_hosted
ENV NEXT_PUBLIC_NORNOPS_EDITION=$NEXT_PUBLIC_NORNOPS_EDITION
# Used by next.config rewrites to reach FastAPI inside the compose network.
ARG INTERNAL_API_URL=http://backend:8000
ENV INTERNAL_API_URL=$INTERNAL_API_URL
ENV NEXT_TELEMETRY_DISABLED=1
RUN npm run build

FROM node:22-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    PORT=3000 \
    HOSTNAME=0.0.0.0
RUN addgroup -g 1001 nodejs && adduser -u 1001 -G nodejs -S nextjs

COPY --from=build /app/public ./public
COPY --from=build --chown=nextjs:nodejs /app/.next/standalone ./
COPY --from=build --chown=nextjs:nodejs /app/.next/static ./.next/static

USER nextjs
EXPOSE 3000

# node:alpine has no wget by default; a failing healthcheck can break Dokploy/Traefik routing.
HEALTHCHECK --interval=30s --timeout=5s --start-period=25s --retries=3 \
    CMD node -e "fetch('http://127.0.0.1:3000/api/health').then((r)=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "server.js"]
