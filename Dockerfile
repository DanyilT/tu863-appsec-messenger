# Build stage: compile native modules (better-sqlite3) when no prebuilt binary matches
FROM node:22-slim AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 make g++ \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev

# Runtime stage: slim image with only the built node_modules
FROM node:22-slim
WORKDIR /app
COPY --from=build /app/node_modules ./node_modules
COPY . .
ENV NODE_ENV=production PORT=3000 DB_PATH=/data/messenger.db DATA_DIR=/data UPLOAD_DIR=/data/uploads
VOLUME /data
EXPOSE 3000
CMD ["sh", "-c", "node src/db/seed.js && node src/server.js"]
