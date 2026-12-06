# Build stage
FROM oven/bun:1.4.5@sha256:3aa040e5445efa09d75bb428a64ba50db13e2b3ac9b6b0c7f145615f62b2ee18 AS builder

WORKDIR /app

# Copy package files
COPY package.json bun.lock ./

# Install the committed resolution with the same Bun version as CI.
RUN bun install --frozen-lockfile

# Copy source
COPY . .

# Build
ENV NEXT_TELEMETRY_DISABLED=1
# Next subtracts one from CIRCLE_NODE_TOTAL; keep build workers at three.
RUN CIRCLE_NODE_TOTAL=4 RAYON_NUM_THREADS=3 TOKIO_WORKER_THREADS=3 \
    UV_THREADPOOL_SIZE=3 bun run build

# Production stage
FROM oven/bun:1.4.5-slim@sha256:b780593f3e10918cbdaec3d5a08d52224b9198069a65eb47812085c2ec007643 AS runner

WORKDIR /app

ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1

# Create non-root user (bun image is distroless-like, use numeric IDs)
RUN echo "nextjs:x:1001:1001::/app:/sbin/nologin" >> /etc/passwd && \
    echo "nodejs:x:1001:" >> /etc/group || true

# Copy built assets
COPY --from=builder /app/public ./public
COPY --from=builder --chown=nextjs:nodejs /app/.next/standalone ./
COPY --from=builder --chown=nextjs:nodejs /app/.next/static ./.next/static

USER nextjs

EXPOSE 3000

ENV PORT=3000
ENV HOSTNAME="0.0.0.0"

CMD ["bun", "server.js"]
