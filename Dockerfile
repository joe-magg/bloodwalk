# bloodwalk with every external tool. Build with ./build_docker.sh
FROM ubuntu:24.04 AS build
RUN apt-get update && apt-get install -y ca-certificates clang curl git lld
ARG BLOOD_VERSION=0.0.19
ARG TARGETARCH=amd64
RUN case "$TARGETARCH" in \
        amd64) arch=x86_64 sum=1ed9c1a22f26a5de04901a0cd2ac4e5dc86fc74dc1151231d30cc01f88a1b9c8 ;; \
        arm64) arch=arm64 sum=248d179c4d42c238a05ab8508b5de2c9ee32782290532274e8056393e46d1e90 ;; \
        *) echo "no Blood release for $TARGETARCH"; exit 1 ;; \
    esac \
    && curl -fsSL -o /tmp/blood.tar.gz "https://github.com/anomalyco/blood/releases/download/v$BLOOD_VERSION/blood-$BLOOD_VERSION-linux-$arch.tar.gz" \
    && echo "$sum  /tmp/blood.tar.gz" | sha256sum -c \
    && mkdir /opt/blood && tar -xzf /tmp/blood.tar.gz -C /opt/blood
WORKDIR /src
COPY package.blood package.lock ./
COPY src src
RUN /opt/blood/blood pkg fetch && /opt/blood/blood build --release bloodwalk.main -o /bloodwalk

FROM ubuntu:24.04
COPY dependencies /tmp/dependencies
RUN /tmp/dependencies/ubuntu.sh && rm -rf /tmp/dependencies /var/lib/apt/lists/*
COPY --from=build /bloodwalk /usr/local/bin/bloodwalk
RUN mkdir -p /analysis && chmod 777 /analysis
WORKDIR /analysis
USER ubuntu
# The link that extraction makes to the scanned file would point to a path that
# only exists inside the container.
ENV BINWALK_RM_EXTRACTION_SYMLINK=1
ENTRYPOINT ["bloodwalk"]
