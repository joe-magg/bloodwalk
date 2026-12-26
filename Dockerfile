# bloodwalk with every external tool. Build with ./build_docker.sh

# The build is pinned in full, so that anyone can reproduce the released binary.
# It is linked statically with musl, so that it runs on any distribution, and
# for generic CPUs, which costs under 2% more instructions.
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09 AS build
RUN apt-get update && apt-get install -y ca-certificates
ARG SNAPSHOT=20261220T000000Z
RUN apt-get update --snapshot "$SNAPSHOT" \
    && apt-get install -y --snapshot "$SNAPSHOT" clang curl git lld musl-dev
ARG BLOOD_VERSION=0.0.22
ARG TARGETARCH
RUN case "${TARGETARCH:-$(dpkg --print-architecture)}" in \
        amd64) arch=x86_64 sum=f2189452575967f00d754e8a9c67dc6a915f9d8e8110b65514dcf52547e20b7b ;; \
        arm64) arch=arm64 sum=2a40114ff137097ea3910351f8859762712af567d5d4387ccf92ed15071da468 ;; \
        *) echo "no Blood release for ${TARGETARCH:-$(dpkg --print-architecture)}"; exit 1 ;; \
    esac \
    && curl -fsSL -o /tmp/blood.tar.gz "https://github.com/anomalyco/blood/releases/download/v$BLOOD_VERSION/blood-$BLOOD_VERSION-linux-$arch.tar.gz" \
    && echo "$sum  /tmp/blood.tar.gz" | sha256sum -c \
    && mkdir /opt/blood && tar -xzf /tmp/blood.tar.gz -C /opt/blood
WORKDIR /src
COPY package.blood package.lock ./
COPY src src
RUN /opt/blood/blood pkg fetch \
    && BLOOD_CPU=generic /opt/blood/blood build --release bloodwalk.main --target "$(uname -m)-unknown-linux-musl" -o /bloodwalk

# What build_release.sh packs: the program, its licence, and those of the work it is
# made from. A static binary contains parts of Blood's standard library and of musl.
FROM build AS release
COPY LICENSE /release/
COPY LICENSE-binwalk LICENSE-delink /tmp/
RUN cp /bloodwalk /release/ \
    && add() { printf '======== %s ========\n\n' "$1"; cat "$2"; printf '\n\n'; } \
    && { add Binwalk /tmp/LICENSE-binwalk; add Delink /tmp/LICENSE-delink; \
         add Blood /opt/blood/LICENSE; \
         add "Third parties in Blood" /opt/blood/THIRD-PARTY-NOTICES.md; \
         add Unicode /opt/blood/UNICODE-LICENSE.txt; \
         add musl /usr/share/doc/musl-dev/copyright; } > /release/THIRD-PARTY-LICENSES.txt

FROM ubuntu:24.04
COPY dependencies /tmp/dependencies
RUN /tmp/dependencies/ubuntu.sh && rm -rf /tmp/dependencies /var/lib/apt/lists/*
COPY --from=build /bloodwalk /usr/local/bin/bloodwalk
COPY --from=release /release/LICENSE /release/THIRD-PARTY-LICENSES.txt /usr/share/doc/bloodwalk/
RUN mkdir -p /analysis && chmod 777 /analysis
WORKDIR /analysis
USER ubuntu
# The link that extraction makes to the scanned file would point to a path that
# only exists inside the container.
ENV BINWALK_RM_EXTRACTION_SYMLINK=1
ENTRYPOINT ["bloodwalk"]
