#!/usr/bin/env bash
# Collects the boot JAR built by `./gradlew build` as release files, without publishing anything:
#   <service>.jar, <service>.jar.sha256 (sha256sum format), <service>.release.json
# Fails when the JAR holds anything besides compiled classes, libraries and committed resources,
# because the repository and its releases are public.
set -euo pipefail
export LC_ALL=C
service=${1:?Supply the service name}
out=${2:?Supply the output directory}
tag=${RELEASE_TAG:-}

fail() { printf 'release-package: %s\n' "$1" >&2; exit 1; }

# Status 1 means no match. Anything higher is an error and must not pass as "no match".
search() {
  local status=0
  grep "$@" || status=$?
  ((status <= 1)) || fail "grep failed with status $status"
  return "$status"
}

jars=()
for jar in build/libs/*.jar; do
  [[ $jar == *-plain.jar ]] || jars+=("$jar")
done
[[ ${#jars[@]} == 1 && -f ${jars[0]} ]] || fail 'expected exactly one boot JAR in build/libs'
jar=${jars[0]}

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
unzip -p "$jar" META-INF/MANIFEST.MF >"$work/manifest"
grep -q '^Start-Class: ' "$work/manifest" || fail 'not an executable Spring Boot JAR'

unzip -Z1 "$jar" >"$work/entries"
search -vE '/$|^META-INF/(MANIFEST\.MF|BOOT\.SF|services/java\.nio\.file\.spi\.FileSystemProvider)$|^org/springframework/boot/loader/.+\.class$|^BOOT-INF/((classpath|layers)\.idx|lib/[^/]+\.jar|classes/.+)$' \
  "$work/entries" >"$work/unexpected" || [[ $? == 1 ]]
[[ ! -s $work/unexpected ]] || { cat "$work/unexpected" >&2; fail 'unexpected JAR entries'; }
# Spring Boot adds this empty marker when a nested library is signed.
if search -Fxq META-INF/BOOT.SF "$work/entries"; then
  unzip -p "$jar" META-INF/BOOT.SF >"$work/marker"
  [[ ! -s $work/marker ]] || fail 'META-INF/BOOT.SF is not empty'
fi

# Resources must be the committed files, byte for byte. File names only are printed.
unzip -q "$jar" 'BOOT-INF/classes/*' -d "$work"
(cd "$work/BOOT-INF/classes" && find . ! -type d ! -name '*.class' ! -path './META-INF/*.kotlin_module' -printf '%P\n') |
  sort >"$work/packaged"
git ls-tree -r --name-only HEAD:src/main/resources | sort >"$work/committed"
diff "$work/committed" "$work/packaged" >&2 || fail 'packaged resources differ from the committed files'
while IFS= read -r file; do
  git show "HEAD:src/main/resources/$file" | cmp -s - "$work/BOOT-INF/classes/$file" ||
    fail "packaged resource differs from the commit: $file"
done <"$work/packaged"

mkdir -p -- "$out"
present=$(ls -A -- "$out")
[[ -z $present ]] || fail 'the output directory is not empty'
cp -- "$jar" "$out/$service.jar"
cd -- "$out"
sha256sum -- "$service.jar" >"$service.jar.sha256"
digest=$(cut -d ' ' -f 1 "$service.jar.sha256")
commit=$(git -C "$OLDPWD" rev-parse HEAD)
jq -n --arg service "$service" --arg version "${tag#v}" --arg commit "$commit" --arg sha256 "$digest" \
  '{service: $service, version: (if $version == "" then null else $version end), commit: $commit, sha256: $sha256}' \
  >"$service.release.json"
cat "$service.jar.sha256" "$service.release.json"
