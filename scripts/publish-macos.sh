#!/usr/bin/env bash
# Upload the locally-built macOS bundle and attach it to a GitLab release.
#
# A GitLab release is metadata plus a list of asset links, so this is two
# steps: upload the file somewhere addressable (the project's Generic Package
# Registry), then attach a link to the release. The release is created if the
# tag pipeline has not made it yet, so the order of the two builds does not
# matter.
set -euo pipefail

cd "$(dirname "$0")/.."

TAG="${1:-}"
if [[ -z "$TAG" ]]; then
    echo "usage: $0 <tag>   (e.g. $0 v1.0.0)" >&2
    exit 1
fi

: "${GITLAB_TOKEN:?Set GITLAB_TOKEN to a personal access token with the api scope}"
GITLAB_HOST="${GITLAB_HOST:-https://gitlab.com}"
PROJECT_PATH="${GITLAB_PROJECT:?Set GITLAB_PROJECT to the project path, e.g. team/aws-inspector-report}"
PROJECT=$(python3 -c "import urllib.parse,os;print(urllib.parse.quote(os.environ['GITLAB_PROJECT'],safe=''))")

VERSION=$(python3 -c "import inspector_report; print(inspector_report.__version__)")
if [[ "$TAG" != "v$VERSION" ]]; then
    # A locally-built artifact bypasses CI's check:version job entirely, so the
    # same guard has to be repeated here.
    echo "Tag $TAG does not match inspector_report.__version__ ($VERSION)." >&2
    exit 1
fi

shopt -s nullglob
ZIPS=(dist/InspectorReport-"${VERSION}"-macos-*.zip)
if [[ ${#ZIPS[@]} -eq 0 ]]; then
    echo "No dist/InspectorReport-${VERSION}-macos-*.zip found. Run ./scripts/build-macos.sh first." >&2
    exit 1
fi

API="$GITLAB_HOST/api/v4/projects/$PROJECT"
PACKAGE="inspector-report"

BODY_FILE=$(mktemp)
trap 'rm -f "$BODY_FILE"' EXIT

upload() {
    local file="$1" name
    name=$(basename "$file")
    local url="$API/packages/generic/$PACKAGE/$VERSION/$name"
    local status
    status=$(curl --silent --show-error --output "$BODY_FILE" \
        --write-out "%{http_code}" --request PUT \
        --header "PRIVATE-TOKEN: $GITLAB_TOKEN" --upload-file "$file" "$url")
    if [[ "$status" == "404" ]]; then
        echo "The Generic Package Registry rejected the upload (404)." >&2
        echo "It may be disabled on this instance; enable it (see docs/RUNNERS.md)," >&2
        echo "or upload via POST $API/uploads and attach the returned URL as an" >&2
        echo "asset link." >&2
        exit 1
    fi
    if [[ "$status" != "200" && "$status" != "201" ]]; then
        echo "Upload of $name failed with HTTP $status:" >&2
        cat "$BODY_FILE" >&2
        exit 1
    fi
    echo "$url"
}

# Create the release if the tag pipeline has not yet.
release_status=$(curl --silent --output /dev/null --write-out "%{http_code}" \
    --header "PRIVATE-TOKEN: $GITLAB_TOKEN" "$API/releases/$TAG")
if [[ "$release_status" == "404" ]]; then
    curl --silent --show-error --fail --request POST \
        --header "PRIVATE-TOKEN: $GITLAB_TOKEN" \
        --data "tag_name=$TAG" --data "name=Inspector Report $TAG" \
        --data "description=Attached platforms: macOS (built locally)." \
        "$API/releases" > /dev/null
    echo "Created release $TAG"
fi

for zip in "${ZIPS[@]}"; do
    for file in "$zip" "$zip.sha256"; do
        [[ -f "$file" ]] || continue
        name=$(basename "$file")
        link=$(upload "$file")
        # Re-running for the same tag replaces rather than duplicates.
        existing=$(curl --silent --header "PRIVATE-TOKEN: $GITLAB_TOKEN" \
            "$API/releases/$TAG/assets/links" \
            | python3 -c "import json,sys;print(next((str(l['id']) for l in json.load(sys.stdin) if l['name']=='$name'), ''))")
        if [[ -n "$existing" ]]; then
            curl --silent --show-error --fail --request DELETE \
                --header "PRIVATE-TOKEN: $GITLAB_TOKEN" \
                "$API/releases/$TAG/assets/links/$existing" > /dev/null
        fi
        curl --silent --show-error --fail --request POST \
            --header "PRIVATE-TOKEN: $GITLAB_TOKEN" \
            --data "name=$name" --data "url=$link" --data "link_type=package" \
            "$API/releases/$TAG/assets/links" > /dev/null
        echo "Attached $name"
    done
done

echo "Done. See $GITLAB_HOST/$PROJECT_PATH/-/releases/$TAG"
