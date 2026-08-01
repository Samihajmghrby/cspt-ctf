# CSPT CTF — production image
# Node 22 is required: the app uses the built-in node:sqlite module,
# which does not exist in Node 20 or earlier. Running in this container
# removes any dependency on the host's local Node version.
FROM node:22-slim

ENV NODE_ENV=production \
    PORT=3000 \
    CSPT_DB=/data/cspt.db

WORKDIR /app

# Install dependencies first (better layer caching).
# Only package.json is needed; there is a single runtime dep (express).
COPY package.json ./
RUN npm install --omit=dev && npm cache clean --force

# Copy application source.
COPY server ./server
COPY public ./public
COPY test.js e2e.js ./
COPY README.md DESIGN.md ./
COPY docker-entrypoint.sh ./

# Data directory for the SQLite database (mounted as a volume in compose).
# Create it and hand ownership to the unprivileged "node" user that ships
# with the official image.
RUN mkdir -p /data \
    && chown -R node:node /data /app \
    && chmod +x docker-entrypoint.sh

USER node

EXPOSE 3000

# Basic liveness check against the auth endpoint (no auth required, returns JSON).
HEALTHCHECK --interval=30s --timeout=4s --start-period=5s --retries=3 \
    CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||3000)+'/auth/me').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

# Entrypoint initializes the DB (idempotent: seeds admin only if missing),
# then starts the server.
ENTRYPOINT ["./docker-entrypoint.sh"]
CMD ["npm", "start"]
