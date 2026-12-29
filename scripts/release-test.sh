#!/usr/bin/env bash
# Tests release-package.sh and the publish step of release.yml with local fixtures and a fake gh.
# Nothing is sent to GitHub.
set -euo pipefail
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.test
export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.test
failed=0

# expect NAME STATUS TEXT: the last run must have this exit status and print TEXT.
expect() {
  if [[ $status == "$2" && $output == *"$3"* ]]; then
    echo "ok: $1"
  else
    printf 'FAILED: %s (status %s)\n%s\n' "$1" "$status" "$output" >&2
    failed=1
  fi
}

mkdir "$work/bin"
# grep and ls fail with status 2 when their arguments contain $BREAK_GREP or $BREAK_LS.
for tool in grep ls; do
  cat >"$work/bin/$tool" <<SH
#!/bin/bash
broken=\${BREAK_${tool^^}:-}
[[ -z \$broken || "\$*" != *"\$broken"* ]] || exit 2
exec $(command -v "$tool") "\$@"
SH
done
cat >"$work/bin/gh" <<'SH'
#!/bin/bash
move() { [[ ${MOVE_AFTER:-} != "$1" ]] || git -C "$REMOTE" tag -f -a -m moved "$TAG" "$OTHER" >/dev/null; }
case "$*" in
  api*releases*) printf '%s\n' "${EXISTING:-}" ;;
  "release create "*" --draft "*) echo DRAFT; move draft ;;
  "release create "*) echo PUBLISHED; move publish ;;
  "release edit "*" --draft=false"*) echo PUBLISHED; move publish ;;
  # The commit lookup resolves annotated tags, as GitHub does.
  api*/commits/refs/tags/*) git -C "$REMOTE" rev-parse "$TAG^{commit}" ;;
  *) echo "unexpected gh call: $*" >&2; exit 9 ;;
esac
SH
chmod +x "$work/bin/"*

# --- release-package.sh ---
mkdir -p "$work/repo/src/main/resources" "$work/repo/build/libs" "$work/jar/META-INF" "$work/jar/BOOT-INF/classes"
cd "$work/repo"
echo 'a: 1' | tee src/main/resources/application.yml >"$work/jar/BOOT-INF/classes/application.yml"
echo 'Start-Class: Test' >"$work/jar/META-INF/MANIFEST.MF"
: >"$work/jar/META-INF/BOOT.SF"
jar=$work/repo/build/libs/app.jar
repack() { (cd "$work/jar" && zip -qr "$jar" .); }
repack
git init -q
git add src
git commit -qm fixture

package() {
  rm -rf -- "$work/out"
  status=0
  output=$(env PATH="$work/bin:$PATH" "$@" bash "$root/scripts/release-package.sh" app "$work/out" 2>&1) || status=$?
}
package
expect 'package a clean JAR' 0 '"service": "app"'
package BREAK_GREP='-vE'
expect 'an error in the entry check fails' 1 'release-package:'
package BREAK_GREP='-Fxq META-INF/BOOT.SF'
expect 'an error in the marker check fails' 1 'release-package:'
package BREAK_LS='-A'
expect 'an unreadable output directory fails' 2 ''
# Keep a class in the archive so extraction succeeds even without the resource.
: >"$work/jar/BOOT-INF/classes/Test.class"
repack
zip -qd "$jar" BOOT-INF/classes/application.yml
package
expect 'a missing resource fails' 1 'packaged resources differ'
echo 'a: 2' >"$work/jar/BOOT-INF/classes/application.yml"
repack
package
expect 'a changed resource fails' 1 'packaged resource differs'
cp src/main/resources/application.yml "$work/jar/BOOT-INF/classes/"
echo 'Manifest-Version: 1.0' >"$work/jar/META-INF/MANIFEST.MF"
repack
package
expect 'a missing Start-Class fails' 1 'not an executable Spring Boot JAR'
echo 'Start-Class: Test' >"$work/jar/META-INF/MANIFEST.MF"
repack
echo 'secret' >"$work/jar/stray.txt"
(cd "$work/jar" && zip -q "$jar" stray.txt)
package
expect 'a stray entry fails' 1 'unexpected JAR entries'

# --- publish step ---
sed -n '/- name: Verify the files and create the release/,$p' "$root/.github/workflows/release.yml" |
  sed '1,/^        run: |$/d; s/^          //' >"$work/publish.sh"
[[ -s $work/publish.sh ]]
remote=$work/server/o/r.git
git init -q "$remote"
git -C "$remote" commit -q --allow-empty -m built
built=$(git -C "$remote" rev-parse HEAD)
git -C "$remote" commit -q --allow-empty -m other
other=$(git -C "$remote" rev-parse HEAD)
mkdir "$work/release"
cd "$work/release"
echo jar >app.jar
sha256sum app.jar >app.jar.sha256
jq -n --arg commit "$built" --arg sha256 "$(cut -d ' ' -f 1 app.jar.sha256)" \
  '{service: "app", version: "1.2.3", commit: $commit, sha256: $sha256}' >app.release.json

# publish TAGGED_COMMIT [VAR=VALUE...]: annotates the tag, then runs the step.
publish() {
  git -C "$remote" tag -f -a -m release v1.2.3 "$1" >/dev/null
  shift
  run_publish "$@"
}
run_publish() {
  status=0
  output=$(env PATH="$work/bin:$PATH" RUNNER_TEMP="$work" GITHUB_SERVER_URL="file://$work/server" \
    GH_REPO=o/r SERVICE=app TAG=v1.2.3 COMMIT="$built" REMOTE="$remote" OTHER="$other" "$@" \
    bash "$work/publish.sh" 2>&1) || status=$?
}
never() { [[ $output != *"$2"* ]] || { echo "FAILED: $1 printed $2" >&2; failed=1; }; }

publish "$built"
expect 'publish an annotated tag through a draft' 0 $'DRAFT\nPUBLISHED'
reject_files() {
  run_publish LC_ALL=C
  expect "$1" 1 "$2"
  never "$1" DRAFT
  never "$1" PUBLISHED
}
touch .extra
reject_files 'an extra file fails' 'Unexpected release files'
rm .extra
cp app.jar.sha256 "$work/checksum"
printf '%064d  app.jar\n' 0 >app.jar.sha256
reject_files 'a wrong checksum fails' 'app.jar: FAILED'
mv "$work/checksum" app.jar.sha256
mv app.release.json "$work/metadata"
jq '.version = "1.2.4"' "$work/metadata" >app.release.json
reject_files 'mismatched metadata fails' 'The build does not match the tag'
mv "$work/metadata" app.release.json

git -C "$remote" tag -f v1.2.3 "$built" >/dev/null
run_publish
expect 'publish a lightweight tag' 0 $'DRAFT\nPUBLISHED'
publish "$other"
expect 'a tag moved before the draft fails' 1 '::error::'
never 'a tag moved before the draft' DRAFT
publish "$built" MOVE_AFTER=draft
expect 'a tag moved after the draft fails' 1 'DRAFT'
never 'a tag moved after the draft' PUBLISHED
publish "$built" MOVE_AFTER=publish
expect 'a tag moved while publishing fails' 1 'PUBLISHED'
git -C "$remote" tag -d v1.2.3 >/dev/null
run_publish
expect 'a deleted tag fails' 1 '::error::'
never 'a deleted tag' DRAFT
publish "$built" EXISTING=v1.2.3
expect 'an existing release fails' 1 'already exists'
publish "$built" BREAK_GREP='-Fxq -- v1.2.3'
expect 'an error in the release check fails' 1 '::error::'
never 'an error in the release check' DRAFT

exit "$failed"
