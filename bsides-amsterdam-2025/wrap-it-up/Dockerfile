FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc libc6-dev socat python3 && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY binary.c flag.c ./
RUN gcc -fno-stack-protector -z execstack -o /app/binary binary.c
RUN gcc -o /flag flag.c

COPY wrapper.py .

# Run over localhost:1337
CMD echo "${FLAG:-CTF{f4k3_fl4g_f0r_t3st1ng\}}" > /flag.txt && \
    unset FLAG && socat -v tcp-l:1337,fork,reuseaddr 'SYSTEM:python3 /app/wrapper.py,stderr'
