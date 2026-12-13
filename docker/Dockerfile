FROM debian:12-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc \
        libc6-dev \
        libssl-dev \
        openssh-server \
        sudo \
        python3 \
    && rm -rf /var/lib/apt/lists/*

COPY docker/vaulttokend.c /opt/vaulttokend.c
RUN gcc -O2 -o /opt/vaulttokend /opt/vaulttokend.c -lssl -lcrypto \
    && strip /opt/vaulttokend \
    && rm /opt/vaulttokend.c

COPY docker/generate_flags.py /opt/generate_flags.py
COPY docker/entrypoint.sh /opt/entrypoint.sh
RUN chmod +x /opt/entrypoint.sh

EXPOSE 7422 22

ENTRYPOINT ["/opt/entrypoint.sh"]
