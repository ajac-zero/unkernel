<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 OpenAI -->

# Milestone 1 verification

The managed Node runtime can attach the existing directory without copying it:

```ts
import { createKernel, nodeFs } from "unkernel/node";

const mounts = () => ({ "/workspace": nodeFs("/workspace") });
const vm = await createKernel({
  worker: true,
  cpus: 4,
  memoryMiB: 2048,
  mounts: mounts(),
  net: { kind: "net", backend: { kind: "direct" } },
});
```

Use `snapshot({ commit })` in worker mode; persist `encodeSnapshot(snapshot)`
inside the commit callback. Restore with the same CPU count, kernel, devices,
and `mounts: mounts()`. The host directory is live storage, not a versioned part
of the snapshot. Host changes while suspended remain visible. Writes reach the
host before the guest write returns; host crash durability still follows normal
filesystem `fsync` semantics. Applications must coordinate external writers.

## Audit and implementation

- `js/node/net.ts`: TCP, connected IPv4/IPv6 UDP and host DNS use the existing
  public/allowlist policy. Sockets receive checked literal IPs. DNS now returns
  both address families. Explicit `egress: "open"` remains a trusted opt-out.
- `js/core/net-wisp.ts`: public-only by default. Local resolution precedes policy
  checks and Wisp CONNECT carries the checked literal IP. Node supplies its
  resolver, including in worker device specs and the CLI. Universal/browser
  callers must supply a trusted resolver; names fail closed without one. Legacy
  fake DNS/proxy resolution requires explicit open policy. Wisp endpoint URLs
  and the proxy implementation are trusted host configuration, not guest input.
- `js/core/net-fetch.ts`, `js/node/net-routes.ts`: string routes check the URL,
  resolved IP and port, pin the HTTP/TLS socket without changing Host/SNI, and
  manually validate every redirect (ten-hop maximum). Browser/universal string
  routes require trusted resolver and pinned-request adapters and fail closed
  without them. Function route handlers are trusted host code.
- `js/core/net-limits.ts`: each backend defaults to 64 pending/active TCP+UDP
  flows, 64 concurrent resolver calls, 16 MiB aggregate payload in each 1000 ms
  window (both directions combined), and 1 MiB queued TCP payload per flow.
  Configure `limits: { connections, bytes, intervalMs, bufferedBytes }` on direct,
  Wisp and fetch backends, or a serializable network backend spec. Over-budget
  flows close rather than buffering indefinitely. Fetch pipelines are bounded.
- Other host fetches (`load.ts`, `block.ts`, `distro-fetch.ts`, `vk-shader.ts`)
  use host-configured kernel/disk/release/shader URLs; guests cannot supply new
  URLs through those interfaces. Disk requests vary ranges, not their URL.
  `http.ts`, `ws.ts`, instance/worker `fetch()` and `connect()` target guest
  loopback through vsock. CLI forwards bridge host listeners to the guest;
  host commands and WASI program handlers are explicitly trusted host features.
  Arbitrary custom backends/route callbacks execute trusted JavaScript and need
  their own policy if they perform network I/O.
- Persistent directories already use 9p over vsock (`mounts.ts`, `9p.ts`). A
  snapshot saves fids, open modes, paths, inode identities and vsock counters,
  not file contents. Restore reopens the supplied filesystem; missing/replaced
  open files fail ESTALE. Mount configuration mismatches fail before boot.
- `nodeFs` now walks Linux ancestors through O_DIRECTORY/O_NOFOLLOW descriptors
  and operates through `/proc/self/fd`, preventing intermediate symlink swaps
  from redirecting operations. Attribute changes use a no-follow file handle.
  Traversal components are rejected. Other platforms retain the existing
  protection and require trusted host writers/no overlapping writable mounts.
  The configured root and its ancestors outside the export are trusted host
  configuration. Existing hard links and host mount points within the export
  expose their contents intentionally; provision the export accordingly.

## Environment and artifacts

Verification used Node 24.23.0 and pnpm 12.14.0 on Linux, 2026-12-01.
`pnpm install --frozen-lockfile` succeeded. The mise pnpm shim is incomplete;
commands used the working `/usr/local/bin/pnpm` with Node 24 first on PATH:

```sh
export PATH="/workspace/.local/share/mise/installs/node/24.23.0/bin:/usr/local/bin:$PATH"
```

No local kernel build or Zig toolchain was present. Guest tests use the upstream
release `v0.2.0-261128-df6d726`: kernel, guest, emulator and ABI sources have no
changes between that commit and this branch's starting commit. The downloaded
bundle and distro images live under ignored `vendor/build`; they are not committed.
The same release supplied `virgl.mjs`, `virgl.wasm` and `kwvk-naga.wasm` under
`vendor/build/gl-wasm` and `vendor/build/vk` for the package build.

Download commands (same release prefix for each file):

```sh
curl -fLsS --max-time 30 https://github.com/pithings/unkernel/releases/download/v0.2.0-261128-df6d726/unkernel.wasm -o vendor/build/bundle/unkernel.wasm
curl -fLsS --max-time 30 https://github.com/pithings/unkernel/releases/download/v0.2.0-261128-df6d726/alpine.erofs -o vendor/build/distro/alpine.erofs
curl -fLsS --max-time 30 https://github.com/pithings/unkernel/releases/download/v0.2.0-261128-df6d726/debian.erofs -o vendor/build/distro/debian.erofs
```

SHA-256:

| Asset | SHA-256 |
| --- | --- |
| unkernel.wasm | `820bc1d4e6d38f09b4e258de42278f5e02d3bb4ab694961163f8dffc9e4e9f12` |
| alpine.erofs | `9d6c94d4bede21d514c1648d82a148b9033445de5e9cf2016ac1ba272b8ce961` |
| debian.erofs | `220c005af53267f26ab23afe540ca1ae8416463012f9ed1b7de2d19f0e055ab9` |

## Persistent workspace results

```sh
UNKERNEL_TEST_CONCURRENCY=1 node --test --test-name-pattern='persistent /workspace|snapshot\(\) with host file systems|worker mode: snapshot\(\{ commit \}\) keeps host file systems' test/api.test.ts
```

All **4 tests passed**. Both modes tested an 8.5 GiB sparse file plus 16 MiB of
nonzero random content, live host writes while suspended, restored guest writes,
and intact pre-snapshot data. Existing tests also verify open descriptors across
restore and ESTALE for deleted/replaced files.

| Mode | Encoded snapshot before growth | After growth |
| --- | ---: | ---: |
| Inline, 256 MiB guest | 18,483,115 bytes | 18,483,115 bytes |
| Worker, 256 MiB guest | 18,614,195 bytes | 18,614,195 bytes |

The host-side 9p regression independently restores a saved export with open files,
checks live host updates and subsequent guest writes, and verifies that an 8.5 GiB
file does not grow the serialized export metadata.

## Test matrix

Counts below are per invocation; overlapping targeted runs are not summed.
`pnpm test` ran typecheck, block (31 passed) and net (21 passed, 1 failed), then
stopped at the UDP failure. Every remaining package test script was invoked
separately as well; browser tests were not requested or run.

| Command | Passed | Failed | Skipped | Result |
| --- | ---: | ---: | ---: | --- |
| `pnpm run typecheck` | — | — | — | passed |
| `pnpm run build` | — | — | — | passed, including browser/Node isolation and worker bundling |
| `npm pack --dry-run` | — | — | — | passed; no distro images in package |
| `pnpm test` | 52 | 1 | 0 | stopped at test:net |
| `pnpm run test:block` | 31 | 0 | 0 | passed |
| `pnpm run test:net` | 21 | 1 | 0 | UDP echo timeout |
| `pnpm run test:egress` | 116 | 1 | 4 | UDP echo timeout; 121 tests |
| `pnpm run test:tty` | 25 | 0 | 0 | passed |
| `pnpm run test:http` | 24 | 0 | 0 | passed |
| `pnpm run test:ws` | 16 | 0 | 0 | passed |
| `pnpm run test:9p` | 28 | 0 | 0 | passed |
| `pnpm run test:distro` | 31 | 0 | 1 | passed; Alpine and Debian |
| `pnpm run test:gl-gpu` | 9 | 0 | 0 | passed |
| `pnpm run test:vk` | 6 | 0 | 1 | passed |
| `pnpm run test:va` | 82 | 0 | 0 | passed |
| `pnpm run test:audio` | 43 | 0 | 0 | passed |
| `pnpm run test:kpatch` | 2 | 0 | 3 | local kernel build artifacts absent |
| `pnpm run test:profile` | 6 | 0 | 0 | passed |
| `pnpm run test:wasi` | 0 | 3 probes unavailable | — | missing both kernel builds and base/base-test cpio |
| `node --test test/runtime-hardening.test.ts test/9p.test.ts` | 57 | 0 | 0 | 29 hardening + 28 9p tests |

The two UDP failures reproduce independently of unkernel: a bare Node `dgram`
server's reply to a connected loopback client fails with `EDESTADDRREQ`. This
happens on both the preinstalled Node 22 and installed Node 24. The policy-denial
cases and TCP/HTTP/Wisp cases pass. The four egress skips depend on interface or
external-public-network availability.

The broad API suite was also attempted with `pnpm run test:api` (64 passed,
1 failed, 1 cancelled, 3 skipped) and `UNKERNEL_TEST_CONCURRENCY=1 pnpm run
test:api` (35 passed, 3 failed, 3 skipped). These attempts preceded the Wisp
compatibility correction below. They did not finish cleanly: the
shared-memory worker case stalled, and later runs ended at the test-process level.
To exercise the remaining cases with a time bound:

```sh
UNKERNEL_TEST_CONCURRENCY=1 node --test --test-timeout=300000 --test-skip-pattern='shm: guest shmem' test/api.test.ts
UNKERNEL_TEST_CONCURRENCY=1 node --test --test-timeout=180000 --test-name-pattern='snapshot\(\{ commit, hold|snapshot.s result|awakeTimeout|SMP:|snapshots and the CPU count|worker mode: messages where|sound ring:|yieldToEventLoop' test/api.test.ts
```

The first reported **126 passed, 2 failed, 3 skipped** before its test process
ended; one failure was the legacy Wisp fixture's proxy-DNS expectation. The Node
open-policy compatibility fix was subsequently verified in a fresh targeted run:

```sh
UNKERNEL_TEST_CONCURRENCY=1 node --test --test-name-pattern='worker mode: Wisp from a net spec' test/api.test.ts
```

That run passed **1/1**. The remainder invocation reported **7 passed, 1 failed**
at the test-process level when reaching the broad SMP coverage. The process-level
termination's cause is not established. These are not green full API results;
shared-memory/SMP coverage and the missing WASI builds still need a suitable
verification environment before deployment. The four mount/snapshot tests above
passed independently, including worker mode. No full-suite success is claimed.

Raw outputs remain in this workspace under `/tmp`: `full-test-final.log`,
`egress-final.log`, `net-final.log`, `distro-final.log`, `hardening-9p-final.log`,
`persistence.log`, `persistence-final.log`, `wisp-api-final.log`, `api-final.log`,
`api-bounded.log`, `api-remainder.log`, `suite-test-*.log`, and `final-test-*.log`.

Final verification on the completed source and built package used this pattern:

```sh
UNKERNEL_TEST_CONCURRENCY=1 node --test --test-name-pattern='persistent /workspace|snapshot\(\) with host file systems|worker mode: snapshot\(\{ commit \}\) keeps host file systems|worker mode: Wisp from a net spec' test/api.test.ts
UNKERNEL_DIST=1 UNKERNEL_TEST_CONCURRENCY=1 node --test --test-name-pattern='persistent /workspace|snapshot\(\) with host file systems|worker mode: snapshot\(\{ commit \}\) keeps host file systems|worker mode: Wisp from a net spec' test/api.test.ts
```

Both invocations passed **5/5**. Logs: `/tmp/persistence-final.log` and
`/tmp/persistence-dist-final.log`. Snapshot sizes vary slightly between boots;
within each run, workspace growth changed their encoded size by **zero bytes**.
