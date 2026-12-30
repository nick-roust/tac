#!/bin/sh
set -eu
umask 022
out=$(mktemp -d ./dist.build.XXXXXXXX)
trap 'rm -rf "$out"' EXIT
test "$(node node_modules/typescript/bin/tsc --version)" = "Version 5.9.3"
node node_modules/typescript/bin/tsc --strict --noUnusedLocals --noUnusedParameters --noUncheckedIndexedAccess \
  --exactOptionalPropertyTypes --verbatimModuleSyntax --erasableSyntaxOnly \
  --rewriteRelativeImportExtensions --declaration --removeComments --target ES2024 \
  --lib ES2024 --module NodeNext --types node --rootDir src --outDir "$out" src/index.ts src/internal/sqlite-worker.ts
mkdir -p "$out/package/internal"
for f in errors index lifecycle open policy types; do
  cp "$out/$f.js" "$out/package/"
  sed -E "s/\.ts(['\"])/.js\1/g" "$out"/$f.d.ts >"$out/package/$f.d.ts"
done
for f in admission credential-crypto credentials issuance-decisions issuance-intent issuance key-provider ledger metrics proof rate recovery schema sqlite-worker sqlite store worker-client; do
  cp "$out/internal/$f.js" "$out/package/internal/"
done
# The compiler rewrites imports but leaves the worker asset URL literal intact.
worker="$out/package/internal/worker-client.js"
test "$(grep -Fc "./sqlite-worker.ts" "$worker")" = 1
sed -i 's|\./sqlite-worker\.ts|./sqlite-worker.js|' "$worker"
rm -rf dist
mv "$out/package" dist
