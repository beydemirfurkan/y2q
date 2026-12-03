# The release image: nothing but the static binary.
# .github/workflows/publish-docker.yml puts the binaries in bin/ before building.
FROM scratch
ARG TARGETARCH
COPY --chmod=755 bin/y2q-${TARGETARCH} /usr/local/bin/y2q
WORKDIR /src
ENTRYPOINT ["/usr/local/bin/y2q"]
