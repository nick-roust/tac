# Installation and configuration

Use the [reference environment](LIMITS.md). TAC uses Node's SQLite and worker modules. Use an ESM entry point and a local disk. A normal installation has no runtime package dependencies.

## Install the verified tarball

Compare the archive digest with a separately trusted value before installing. Use the archive from the intended release. Do not use a floating version.

```sh
printf '%s  %s\n' '<trusted SHA-256>' 'roust-tac-0.0.1.tgz' | sha256sum -c -
npm install --offline --ignore-scripts --no-audit --no-fund ./roust-tac-0.0.1.tgz
node --input-type=module -e "import { openTac } from '@roust/tac'; console.log(typeof openTac)"
```

The last command prints `function`. Keep the ESM worker file beside the other compiled modules. Use NodeNext resolution with the reference TypeScript version. Do not import implementation paths.

## Build from the source release

Use Linux x64 with Node 24.15.0, npm 11.12.1, a POSIX shell, GNU sed and coreutils. In a clean source checkout:

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm test
npm pack --offline --ignore-scripts
sha256sum roust-tac-0.0.1.tgz
```

The lock pins development dependencies. The first step needs the registry or a populated cache. Build emits JavaScript, declarations and the SQLite worker into `dist/`. The package includes the compiled modules, metadata, README and license. It excludes examples and tests. Rebuild after a source change. Run `npm run build` before `npm run typecheck` on a fresh tree so TypeScript can resolve root exports.

## Verify the archive in a separate project

Run from the clean build directory after creating the archive. A separate folder prevents package self-resolution from hiding missing files. This example assumes a locally available npm cache from the preceding install.

```sh
project=$(mktemp -d)
cp roust-tac-0.0.1.tgz "$project/"
cp -R examples "$project/"
cp package.json package-lock.json "$project/"
cd "$project"
node --input-type=module <<'JS'
import fs from 'node:fs'
const p = JSON.parse(fs.readFileSync('package.json', 'utf8'))
const manifest = { private: true, type: 'module', devDependencies: p.devDependencies }
fs.writeFileSync('package.json', JSON.stringify(manifest))
JS
npm ci --offline --ignore-scripts --no-audit --no-fund
npm install --offline --ignore-scripts --no-audit --no-fund ./roust-tac-0.0.1.tgz
./node_modules/.bin/tsc -p examples/tsconfig.json
node --test --test-concurrency=1 out/0*.js
```

Use fresh disposable stores for the examples. Keep real setup separate. The [setup example](../examples/support.ts) shows all fields including file creation.

## Configure an installation

| Field | Choice |
|---|---|
| `store.path` | Canonical absolute path in a trusted, private local directory. Leave the file absent when provisioning. |
| `store.installation` | Stable 32-character lowercase hex ID from 16 random bytes. Keep it with the installation record. |
| `store.mode` | `provision` once, then `existing`. Treat open failures as a readiness failure. |
| `namespace` | Stable, installation-specific label of 1–128 ASCII letters, digits, underscores or hyphens. |
| `keys.active`, `keys.sources` | Active version and array of version/path pairs. Provision one independently random 32-byte binary root. Keep older required versions available. |
| `clock` | `system`. Require trusted time. Resolve clock failures before resuming traffic. |
| `bounds` | Set every [capacity dimension](OPERATIONS.md#capacity-and-observability) to an explicit finite value. Omit issuanceDecisions for v4. Set it for v5. |

Set directories to 0700 and files to 0600 under the service user. Keep key and store directories separate. Each open creates a worker. Check the result before declaring readiness. For persistence, retain the same installation, namespace, root material and compatible bounds across restarts. See [operating procedures](OPERATIONS.md) for closure, backups and recovery. Never replace missing keys automatically.
