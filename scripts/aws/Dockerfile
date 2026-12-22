# sha from https://hub.docker.com/layers/library/eclipse-temurin/25.0.5.1_2-jre-resolute/images/sha256-1e7c7628a7039379d9c207e91f9532e13cfae43482c2f5c82b6efc901a0d853f
FROM eclipse-temurin@sha256:1e7c7628a7039379d9c207e91f9532e13cfae43482c2f5c82b6efc901a0d853f

WORKDIR /app

# Nitro starts entrypoint.sh directly and does not use the base image Pebble supervisor.
RUN rm -f /usr/bin/pebble

ARG JAR_NAME=uid2-operator
ARG JAR_VERSION=1.0.0
ARG IMAGE_VERSION=1.0.0.unknownhash
ARG IDENTITY_SCOPE=UID2

ENV JAR_NAME=${JAR_NAME}
ENV JAR_VERSION=${JAR_VERSION}
ENV IMAGE_VERSION=${IMAGE_VERSION}
ENV IDENTITY_SCOPE=${IDENTITY_SCOPE}
ENV enclave_platform=aws-nitro

# GNU coreutils replaces uutils: the uutils multi-call binary rejects its tools inside the enclave.
RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends net-tools curl jq cron syslog-ng-core \
    && apt-get install -y --allow-remove-essential coreutils-from-gnu coreutils-from-uutils- rust-coreutils- \
    && apt-get purge -y --autoremove fontconfig fonts-dejavu-core fonts-dejavu-mono \
    && rm -rf /var/lib/apt/lists/*

COPY ./target/${JAR_NAME}-${JAR_VERSION}-jar-with-dependencies.jar /app/${JAR_NAME}-${JAR_VERSION}.jar
COPY ./static             /app/static
COPY ./libjnsm.so         /app/lib/
COPY ./vsockpx            /app/
COPY ./entrypoint.sh      /app/
COPY ./proxies.nitro.yaml /app/
COPY ./conf/*.json              /app/conf/
COPY ./conf/*.xml               /app/conf/
COPY ./syslog-ng-client.conf    /etc/syslog-ng/syslog-ng.conf

RUN chmod +x /app/vsockpx && chmod +x /app/entrypoint.sh


CMD ["/app/entrypoint.sh"]
