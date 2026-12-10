FROM node:22-alpine3.21

WORKDIR /app

RUN apk add --no-cache chromium chromium-chromedriver zip

# Install app
COPY app/package*.json ./
RUN npm install
COPY app/ ./

# Create source code .zip
RUN mkdir /tmp/irc
COPY Dockerfile docker-compose.dummy.yml .dockerignore /tmp/irc/
RUN cp -r . /tmp/irc/app
RUN sed -i '/sed -i/d' /tmp/irc/Dockerfile && \
    sed -i '/mv \/tmp\/irc\/docker-compose\.dummy/d' /tmp/irc/Dockerfile && \
    sed -i 's/docker-compose\.dummy\.yml/docker-compose\.yml/g' /tmp/irc/Dockerfile && \
    mv /tmp/irc/docker-compose.dummy.yml /tmp/irc/docker-compose.yml
RUN cd /tmp && rm -rf irc/app/node_modules && \
    zip -r /app/public/irc.zip irc && \
    rm -rf /tmp/irc

EXPOSE 3000
CMD ["npm", "start"]
