FROM node:current-alpine

WORKDIR /app

RUN apk add --no-cache chromium

COPY package*.json .
RUN npm i

COPY . .

CMD ["node", "index.js"]
