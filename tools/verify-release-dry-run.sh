#!/bin/sh
# Build and describe this repository's release artifacts without publishing.
set -eu

repository_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$repository_root"

usage() {
    echo "usage: $0 [--list | --self-test]" >&2
    exit 2
}

list_builds() {
    cat <<'EOF'
image control: Dockerfile (context .)
image web: web/Dockerfile (context web)
image paperless: deploy/Paperless.Dockerfile (context deploy)
image backup: deploy/Backup.Dockerfile (context deploy)
image postgres: deploy/Postgres.Dockerfile (context deploy)
artifact control-container-driver: Dockerfile target driver-artifact
record: release-metadata.json
EOF
}

self_test() {
    for file in Dockerfile web/Dockerfile deploy/Paperless.Dockerfile deploy/Backup.Dockerfile deploy/Postgres.Dockerfile deploy/release-contract.json; do
        test -f "$file" || { echo "release input is missing: $file" >&2; exit 1; }
    done
    list_builds | grep -q '^image control:'
    test "$(list_builds | grep -c '^image ')" -eq 5
    echo "Release dry-run wrapper passed self-validation"
}

case "${1:-}" in
    --list) test "$#" -eq 1 || usage; list_builds; exit 0 ;;
    --self-test) test "$#" -eq 1 || usage; self_test; exit 0 ;;
    "") ;;
    *) usage ;;
esac

registry=${REGISTRY:-}
repository_prefix=${REPOSITORY_PREFIX:-}
package_token=${GITHUB_TOKEN:-}
revision=${RELEASE_REVISION:-$(git rev-parse HEAD)}
output=${RELEASE_DRY_RUN_OUTPUT:-release/dry-run}
test -n "$registry" || { echo "REGISTRY is required for deterministic image references" >&2; exit 2; }
test -n "$repository_prefix" || { echo "REPOSITORY_PREFIX is required for deterministic image references" >&2; exit 2; }
test -n "$package_token" || { echo "GITHUB_TOKEN with read-only package access is required" >&2; exit 2; }
test "$revision" = "$(git rev-parse HEAD)" || { echo "RELEASE_REVISION must equal the checked-out revision" >&2; exit 1; }
case "$revision" in *[!0-9a-f]*|"") echo "RELEASE_REVISION must be a full lowercase Git SHA" >&2; exit 2 ;; esac
test "${#revision}" -eq 40 || { echo "RELEASE_REVISION must be a full lowercase Git SHA" >&2; exit 2; }
test -z "$(git status --porcelain --untracked-files=all)" || { echo "release dry-run requires a clean checkout" >&2; exit 1; }
if test -e "$output" && test -n "$(find "$output" -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null)"; then
    echo "RELEASE_DRY_RUN_OUTPUT must be absent or empty: $output" >&2
    exit 1
fi

command -v docker >/dev/null
command -v jq >/dev/null
docker info >/dev/null
docker buildx version >/dev/null
python3 tools/validate_contract.py

temporary=$(mktemp -d)
cleanup_release_dry_run() {
    rm -rf -- "$temporary"
}
trap cleanup_release_dry_run EXIT HUP INT TERM
npmrc="$temporary/npmrc"
printf '//npm.pkg.github.com/:_authToken=%s\n' "$package_token" > "$npmrc"
chmod 0600 "$npmrc"
mkdir -p "$output"
printf '{}\n' > "$output/images.json"

build_image() {
    name=$1
    context=$2
    dockerfile=$3
    image="$registry/$repository_prefix/mb-$name"
    metadata="$temporary/metadata-$name.json"
    docker buildx build \
        --platform linux/amd64 \
        --file "$context/$dockerfile" \
        --secret "id=npmrc,src=$npmrc" \
        --build-arg "SOURCE_COMMIT=$revision" \
        --label "org.opencontainers.image.revision=$revision" \
        --label "org.opencontainers.image.title=mb-$name" \
        --tag "$image:$revision" \
        --metadata-file "$metadata" \
        --output type=docker \
        "$context"
    digest=$(jq -er '."containerimage.digest"' "$metadata")
    jq --arg name "$name" --arg reference "$image@$digest" \
        '. + {($name): $reference}' "$output/images.json" > "$temporary/images.next.json"
    mv "$temporary/images.next.json" "$output/images.json"
}

build_image control . Dockerfile
build_image web web Dockerfile
build_image paperless deploy Paperless.Dockerfile
build_image backup deploy Backup.Dockerfile
build_image postgres deploy Postgres.Dockerfile

docker buildx build --target driver-artifact --output "type=local,dest=$output/driver" .
test -x "$output/driver/control-container-driver"
driver_sha256=$(sha256sum "$output/driver/control-container-driver" | cut -d' ' -f1)
expected=$(jq -r '[.images | to_entries[] | select(.value.source_repository == "MakersBrain/mb-control-plane") | .key] | sort | join(",")' deploy/release-contract.json)
actual=$(jq -r '[keys[]] | sort | join(",")' "$output/images.json")
test "$expected" = "$actual" || { echo "built image set [$actual] differs from contract [$expected]" >&2; exit 1; }

jq -n \
    --arg schema "mb.control-plane.release.v1" \
    --arg repository "${GITHUB_REPOSITORY:-MakersBrain/mb-control-plane}" \
    --arg commit "$revision" \
    --arg contract_release "$(jq -r .release deploy/release-contract.json)" \
    --arg schema_release "$(jq -r .schema_release deploy/release-contract.json)" \
    --arg driver_sha256 "$driver_sha256" \
    --slurpfile images "$output/images.json" \
    '{schema: $schema, source: {repository: $repository, commit: $commit}, contract_release: $contract_release, schema_release: $schema_release, image_count: ($images[0] | length), artifacts: {control_driver: {sha256: $driver_sha256}}, images: $images[0]}' \
    > "$output/release-metadata.json"
jq -e '.image_count == 5 and (.images | length) == 5' "$output/release-metadata.json" >/dev/null
echo "release dry-run record: $output/release-metadata.json"
