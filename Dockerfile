FROM node:22-slim
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
COPY . .
ENV NODE_ENV=production PORT=3000 DB_PATH=/data/messenger.db DATA_DIR=/data UPLOAD_DIR=/data/uploads
VOLUME /data
EXPOSE 3000
CMD ["sh", "-c", "node src/db/seed.js && node src/server.js"]
