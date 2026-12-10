FROM alpine:edge

ENV PUPPETEER_SKIP_DOWNLOAD=true

WORKDIR /usr/app
COPY ./src/package.json .
RUN apk add --no-cache nodejs npm socat chromium && \
	npm install

COPY ./src/ .
CMD ["/bin/sh", "-c", "exec socat TCP-LISTEN:55555,fork,reuseaddr EXEC:\"node /usr/app/bot.js\""]
