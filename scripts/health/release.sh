#!/usr/bin/env bash
# Packs the site for use without internet and puts it in the release "offline-latest" (used by .github/workflows/pages.yml).
# The version that was there stays next to it as …-previous.zip, so "Restore an earlier version" has something to go back to.
# The new file is uploaded first and only then takes the name, so the download link always works.
set -euo pipefail
repo="$GITHUB_REPOSITORY" tag=offline-latest name=cyber-defense-academy-offline
version="${GITHUB_SHA:0:7}"

rm -f "$name.zip" "$name-new.zip"
zip -qr9 "$name-new.zip" dist START-HERE.html start-offline.cmd start-offline.sh offline-server.cjs LICENSE NOTICE.md

gh release view "$tag" --repo "$repo" > /dev/null 2>&1 || gh release create "$tag" --repo "$repo" --latest --title "Offline package" \
  --notes "Extract the whole zip, then open START-HERE.html. No internet and no installation needed. $name-previous.zip is the version before this one."

asset() { gh api "repos/$repo/releases/tags/$tag" --jq ".assets[] | select(.name == \"$1\") | $2"; }
remove() { local id; id=$(asset "$1" .id); if [ -n "$id" ]; then gh api -X DELETE "repos/$repo/releases/assets/$id" > /dev/null; fi; }
rename() { gh api -X PATCH "repos/$repo/releases/assets/$1" -f name="$2" -f label="$3" > /dev/null; }

remove "$name-new.zip"
gh release upload "$tag" "$name-new.zip" --repo "$repo"
new=$(asset "$name-new.zip" .id)
current=$(asset "$name.zip" .id)
if [ -n "$current" ]; then
  label=$(asset "$name.zip" '.label // ""')
  if [[ "$label" == *"version $version"* ]]; then
    remove "$name.zip" # the same version published again: keep the one before it
  else
    remove "$name-previous.zip"
    old=$(sed -n 's/.*(version \([0-9a-f]\{7\}\)).*/\1/p' <<< "$label")
    rename "$current" "$name-previous.zip" "$name-previous.zip (${old:+version $old, }the one before)"
  fi
fi
rename "$new" "$name.zip" "$name.zip (version $version)"
echo "### Offline package: version $version" >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
