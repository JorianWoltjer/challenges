FROM python:alpine

RUN apk add --no-cache socat

WORKDIR /app
COPY pow.py .

CMD ["socat", "-v", "TCP-LISTEN:1337,reuseaddr,fork", "EXEC:python3 pow.py,stderr"]
