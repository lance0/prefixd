# Build stage
FROM oven/bun:1.5.0@sha256:01967713f1169462f5d7a800801b3371a1061262bb44b9425a9049cee5d8eed8 AS builder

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
FROM oven/bun:1.5.0-slim@sha256:87bb0c95059d336a4f0eeb75385e4035a6027e7323ac0d91587c2fa83e44123d AS runner

WORKDIR /app

ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1
# Re-resolve PREFIXD_API promptly when the controller container gets a new address.
ENV BUN_CONFIG_DNS_TIME_TO_LIVE_SECONDS=0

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
