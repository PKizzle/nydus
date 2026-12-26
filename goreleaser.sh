#!/bin/bash

GOOS=$(go env GOOS)
if [ -z "$GOARCH" ]; then
    GOARCH=$(go env GOARCH)
    echo "GOARCH is not set, use GOARCH=$GOARCH"
fi

# The packages install the binaries to /usr/bin; the sample unit and config name /usr/local/bin.
mkdir -p nydus-static/package
for f in misc/performance/nydus-snapshotter.service misc/configs/containerd-nydus-config.toml; do
    sed 's#/usr/local/bin/#/usr/bin/#g' "$f" > "nydus-static/package/$(basename "$f")"
done

# One build per binary: goreleaser compiles a placeholder, which the hook replaces with the real one.
builds() {
    for b in nydusify nydus-image nydusctl nydusd containerd-nydus nydus-migrate nydus-credential-bridge \
        nydus-optimizer-nri-plugin nydus-prefetchfiles-nri-plugin; do
        cat <<EOB
  - main: contrib/goreleaser/main.go
    id: $b
    binary: $b
    goos:
      - $GOOS
    goarch:
      - $GOARCH
    env:
      - CGO_ENABLED=0
    hooks:
      post:
        - cp nydus-static/{{ .Name }} dist/{{ .Name }}_{{ .Target }}/{{ .Name }}
EOB
    done
}

cat <<EOF > .goreleaser.yml
version: 2
# release.yml publishes the release before this runs: goreleaser only adds its assets, so it
# must leave the draft flag, title and notes alone.
release:
  draft: false
  replace_existing_draft: true
  mode: keep-existing
  prerelease: auto
  make_latest: "{{ .Env.MAKE_LATEST }}"
  name_template: "Eutykos {{ .Tag }}"

before:
  hooks:
    - go mod download

builds:
$(builds)

archives:
  - name_template: "nydus-static-{{ .Version }}-{{ .Os }}-{{ .Arch }}"
    formats: ["zip"]

checksum:
  name_template: "checksums-{{ .Version }}-$GOOS-$GOARCH.txt"

snapshot:
  version_template: "{{ .Tag }}-next"

changelog:
  sort: asc
  filters:
    exclude:
      - "^docs:"
      - "^test:"

nfpms:
  - id: nydus-static
    maintainer: PKizzle/eutykos <https://github.com/PKizzle/eutykos>
    homepage: https://github.com/PKizzle/eutykos
    file_name_template: "nydus-static-{{ .Version }}-{{ .Os }}-{{ .Arch }}"
    package_name: nydus-static
    description: Static binaries of Eutykos, a fork of Nydus, to build, convert, mount and serve Nydus images, including the containerd snapshotter containerd-nydus.
    license: "Apache 2.0"
    bindir: /usr/bin

    formats:
      - rpm
      - deb
    # No package scripts: restarting or stopping the snapshotter affects live container mounts,
    # so that stays with the administrator.
    contents:
      - src: nydus-static/configs
        dst: /etc/nydus/configs
        type: config|noreplace
      - src: nydus-static/package/containerd-nydus-config.toml
        dst: /etc/nydus/config.toml
        type: config|noreplace
      - src: nydus-static/package/nydus-snapshotter.service
        dst: /usr/lib/systemd/system/nydus-snapshotter.service
EOF
