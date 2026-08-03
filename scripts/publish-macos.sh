#!/usr/bin/env bash
# Upload the locally-built macOS bundle and attach it to a GitLab release.
#
# A GitLab release is metadata plus a list of asset links, so this is two
# steps: upload the file somewhere addressable (the project's Generic Package
# Registry), then attach a link to the release. Both this script and the
# pipeline's release job check whether the release already exists before
# creating one, so whichever side runs first creates it and the other just
# adds its own asset links - the order of the two builds does not matter.
set -euo pipefail

cd "$(dirname "$0")/.."

TAG="${1:-}"
if [[ -z "$TAG" ]]; then
    echo "usage: $0 <tag>   (e.g. $0 v1.0.0)" >&2
    exit 1
fi

: "${GITLAB_TOKEN:?Set GITLAB_TOKEN to a personal access token with the api scope}"
# No default: this design is self-hosted everywhere else it's configured
# (see docs/RUNNERS.md), so silently defaulting to gitlab.com would send a
# self-hosted PAT to the wrong host and fail with an opaque curl: (22).
GITLAB_HOST="${GITLAB_HOST:?Set GITLAB_HOST to the GitLab instance for this project, e.g. https://gitlab.example.com}"
echo "Using GitLab host: $GITLAB_HOST"
PROJECT_PATH="${GITLAB_PROJECT:?Set GITLAB_PROJECT to the project path, e.g. team/aws-inspector-report}"
PROJECT=$(python3 -c "import urllib.parse,os;print(urllib.parse.quote(os.environ['GITLAB_PROJECT'],safe=''))")

VERSION=$(python3 -c "import inspector_report; print(inspector_report.__version__)")
if [[ "$TAG" != "v$VERSION" ]]; then
    # A locally-built artifact bypasses CI's check:version job entirely, so the
    # same guard has to be repeated here.
    echo "Tag $TAG does not match inspector_report.__version__ ($VERSION)." >&2
    exit 1
fi

# The release-creation POST below omits `ref`, which GitLab requires when the
# tag doesn't exist yet - passing `ref` instead would create the tag as an
# unwanted side effect of publishing. Check first and fail with a clear
# instruction rather than either of those.
if ! git ls-remote --exit-code --tags origin "refs/tags/$TAG" >/dev/null 2>&1; then
    echo "Tag $TAG was not found on origin (or origin could not be reached)." >&2
    echo "Push the tag first: git push origin $TAG" >&2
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
    if [[ "$status" == "400" ]]; then
        echo "Upload of $name failed with HTTP 400 - most likely because" >&2
        echo "$PACKAGE version $VERSION has already been published and this" >&2
        echo "project does not allow duplicate packages. Bump __version__ in" >&2
        echo "inspector_report/__init__.py and re-tag, or allow duplicates for" >&2
        echo "this package under Settings > Packages and registries >" >&2
        echo "Package registry > Duplicate packages." >&2
        echo "Response body:" >&2
        cat "$BODY_FILE" >&2
        exit 1
    fi
    if [[ "$status" != "200" && "$status" != "201" ]]; then
        echo "Upload of $name failed with HTTP $status:" >&2
        cat "$BODY_FILE" >&2
        exit 1
    fi
    echo "$url"
}

# Create the release if the tag pipeline has not yet. See the file header:
# both sides of this check for an existing release before creating one, so
# order between the Mac build and the tag pipeline does not matter.
release_status=$(curl --silent --output /dev/null --write-out "%{http_code}" \
    --header "PRIVATE-TOKEN: $GITLAB_TOKEN" "$API/releases/$TAG")
case "$release_status" in
    404)
        curl --silent --show-error --fail --request POST \
            --header "PRIVATE-TOKEN: $GITLAB_TOKEN" \
            --data "tag_name=$TAG" --data "name=Inspector Report $TAG" \
            --data "description=macOS build attached below. The Windows build is attached by the tag pipeline; if no Windows asset is listed, the pipeline has not finished." \
            "$API/releases" > /dev/null
        echo "Created release $TAG"
        ;;
    200)
        echo "Release $TAG already exists; adding macOS asset links."
        ;;
    *)
        echo "Could not check release $TAG: HTTP $release_status." >&2
        echo "If this is 401 or 403, GITLAB_TOKEN likely needs the 'api' scope." >&2
        exit 1
        ;;
esac

for zip in "${ZIPS[@]}"; do
    for file in "$zip" "$zip.sha256"; do
        [[ -f "$file" ]] || continue
        name=$(basename "$file")
        link=$(upload "$file")
        # Re-running for the same tag replaces the release's asset link
        # rather than duplicating it. That is separate from the package file
        # underneath the link, which the registry itself may refuse to
        # re-upload - see the 400 handling in upload() above.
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
