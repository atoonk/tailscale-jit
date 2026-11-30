# jitd's container image. shopmonkeyus/jitd-image builds and pushes it for each
# release tag: it checks out this repo at the tag, puts the release's own
# jitd-linux-amd64 (checked against SHA256SUMS) in dist/, and runs
#   docker build --platform linux/amd64 .
# So the image runs the same bytes as the release asset, and this public repo
# needs no registry access. To build locally after the release workflow's build:
#   CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o dist/jitd-linux-amd64 ./jitd
#
# jitd is static (modernc.org/sqlite is pure Go), so distroless/static is
# enough: CA certificates and tzdata, no shell. The base is pinned by digest
# (the multi-arch index for :nonroot) so a rebuild of the same tag gets the
# same base.
FROM gcr.io/distroless/static:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

COPY --chmod=0555 dist/jitd-linux-amd64 /jitd

# distroless's nonroot user. Kubernetes may run it as another non-root UID;
# jitd only writes to its -state-dir, -data and TMPDIR.
USER 65532:65532
ENTRYPOINT ["/jitd"]
