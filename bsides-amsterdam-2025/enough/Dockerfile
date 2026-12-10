FROM python:alpine

RUN apk add --no-cache socat

WORKDIR /app
COPY chall.py ./

EXPOSE 1337

CMD ["socat", "TCP-LISTEN:1337,reuseaddr,fork", "EXEC:python3 chall.py,stderr"]
