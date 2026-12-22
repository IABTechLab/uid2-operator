# sha from https://hub.docker.com/layers/library/eclipse-temurin/25.0.5.1_2-jre-alpine-3.23/images/sha256-a9ad5ffc0593db3a5ae4042a31c0d0d7a27320540d7e4de809e845f6809b1399
FROM eclipse-temurin@sha256:a9ad5ffc0593db3a5ae4042a31c0d0d7a27320540d7e4de809e845f6809b1399

LABEL "tee.launch_policy.allow_env_override"="API_TOKEN_SECRET_NAME,DEPLOYMENT_ENVIRONMENT,CORE_BASE_URL,OPTOUT_BASE_URL,DEBUG_MODE,SKIP_VALIDATIONS"
LABEL "tee.launch_policy.log_redirect"="always"

# Headless service: remove the unused font support (fontconfig brings libexpat, libpng and freetype)
RUN apk del --no-cache fontconfig ttf-dejavu

WORKDIR /app
EXPOSE 8080
EXPOSE 9080

ARG JAR_NAME=uid2-operator
ARG JAR_VERSION=1.0.0-SNAPSHOT
ARG IMAGE_VERSION=1.0.0.unknownhash
ENV enclave_platform=gcp-oidc
ENV IDENTITY_SCOPE=UID2
ENV IMAGE_VERSION=${IMAGE_VERSION}
ENV REGION=default

COPY ./target/${JAR_NAME}-${JAR_VERSION}-jar-with-dependencies.jar /app/uid2-operator.jar
COPY ./target/${JAR_NAME}-${JAR_VERSION}-sources.jar /app
COPY ./target/${JAR_NAME}-${JAR_VERSION}-static.tar.gz /app/static.tar.gz
COPY ./conf/*.json /app/conf/
COPY ./conf/*.xml /app/conf/

RUN tar xzvf /app/static.tar.gz --no-same-owner --no-same-permissions && rm -f /app/static.tar.gz

RUN mkdir -p /opt/uid2 && chmod 777 -R /opt/uid2 && mkdir -p /app && chmod 705 -R /app && mkdir -p /app/file-uploads && chmod 777 -R /app/file-uploads

CMD ["java","-XX:MaxRAMPercentage=95","-XX:-UseCompressedOops","-XX:+PrintFlagsFinal","-Djava.security.egd=file:/dev/./urandom","-Dvertx.logger-delegate-factory-class-name=io.vertx.core.logging.SLF4JLogDelegateFactory","-Dlogback.configurationFile=/app/conf/logback.xml","-jar","/app/uid2-operator.jar"]
