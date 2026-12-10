FROM node:22-bookworm-slim

# sqlite3 ships native bindings and must compile during npm install
RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 make g++ sqlite3 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY package*.json ./
# Prebuilt sqlite3 binaries can target a newer glibc than bookworm; compile against this image.
RUN npm install --omit=dev --build-from-source=sqlite3

COPY index.js ./
COPY views ./views/
COPY public ./public/

RUN chown -R node:node /app
USER node

EXPOSE 3000
ENV NODE_ENV=production
CMD ["npm", "start"]
