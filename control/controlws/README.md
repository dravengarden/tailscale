# CF tailnet recovery

Recovery is opt-in. In sing-box, use the CF primary client and set
`ControlClientConfig.Recovery` to a `*RecoveryConfig` before `NewControlClient`.
Leave it nil for legacy, shadow and guarded fallback. Nil adds no recovery
loop, listener or files. Keep a single client per durable verifier, retain
the tsnet node key and install `NewDiscoKeyStore(verifier, edge, telemetry)`
on `tsnet.Server.DiscoKeyStore` before starting tsnet.

* Provision the same `HawkID` (stable device ID) and TCP `Port` on all devices.
  Permit that port in policy. On clients set `DialContext(ctx, addrPort)`.
  Check that `PeerForIP` resolves the exact host route to Hawk, then use
  `ExportNetstack().DialContextTCPWithBind` with the matching local tailnet
  IP in either TUN or userspace mode. Return errors without host fallback.
* On Hawk set `MirrorDir` (dedicated 0700 directory) and `PublicationDir`
  (read-only). After a verified map is installed, pass an exact Hawk IP
  `Server.Listen` TCP listener to `client.ServeRecovery(ln)` in its own
  goroutine. It owns the listener. Rebind after pause, lease loss or address
  change when active again. Keep blocking calls outside NetMap callbacks.
  The endpoints are `GET /bundle` (204 before recovery), `GET /runtime_snapshot`
  and `POST /runtime_update` (own identity only).
* Expose `MirrorSnapshot() (map[string][]byte, error)` over operator-only
  local IPC. Copy the returned files to a fresh private `--state` directory.
  Abort on error. Keep the signer's complete `--bundles` archive and matching
  `.basis` records private. Publish only the exact issued bundle by atomic
  rename to `PublicationDir/current.json`. Hawk checks it every five seconds.
  Remove `current.json` after the Worker adopts the recovery state.
* Pass file bytes to `ImportRecovery([]byte) error` on the running, unpaused
  client. Import a delegated bundle first, then separate runtime snapshots or
  peer `ExportRuntime() ([]byte, error)` updates. Limit IPC inputs to 8 MiB
  (16 KiB for updates). Exchange requires valid mutual keys and a direct path.
  Unsigned path hints never travel through recovery. Missing paths need
  separate repair. Keep issuing before the lease or delegation ends.

After five minutes without a compatible Worker session, clients poll every
30 seconds while active. Certificates renew at half their 24-hour TTL.
A reachable Worker below the accepted epoch cannot replace policy. Its
socket stays available for adoption broadcasts, but `Connected()` stays false
and pongs do not suppress recovery. Watch for `control_worker_below_floor`.

## When the Worker refuses a bundle

Reconnect Hawk to the Worker and take a fresh `MirrorSnapshot()`. Hawk saves
a below-floor projection from the Worker socket as a bare authority envelope
after checking the authority signature, format and time. Hawk's local
revocations and minimum auth epochs do not filter this historical copy.
The signer combines those floors across the mirror and bundle archive.
This leaves the live lease, map, peer keys and session unchanged. Publication,
poll and import cannot supply this historical state. Check the snapshot for
the Worker's expected epoch and revision before signing. If the projection
is missing, check mirror errors, clock and signature and obtain a fresh
Worker projection. A restart cannot recover a write that failed.

The mirror keeps the latest 32 entries by epoch, revision and issue time,
plus the highest authority revision (latest issue on ties) in the current
epoch and the most recent earlier authority epoch, even across skipped
epochs. The former records delegation use and the latter supplies the
recovery basis. The snapshot contains at most **34 files**, each at most
8 MiB. Allow space for one additional file during atomic replacement.
A snapshot fails if it lacks the durable floor or a required authority
state observed by this process.

Use the snapshot as `--state` with the original `--bundles` archive including
its private basis records. Run `issue` again, adding `--rebase` when requested.
Publish the correction and POST it to `/v1/admin/break-glass`. When a
below-floor session receives a compatible projection, the client reconnects
once with jitter to obtain a fresh peer list. Existing verified peers stay
available during the reconnect. Never lower the floor. Until correction,
devices cannot enforce revocations they have not learned. If the lease
lapses first, use file import.

## Reproduce the Rust interoperability tests

From the Go repository root, set `STORMBIRD` to the recovery repository.
The Rust test uses its CLI with a test clock, synthetic keys and the
Worker's adoption rules. Only the temporary archive receives a test driver.

```bash
set -eu
d=$(mktemp -d)
git -C "$STORMBIRD" archive 5b81aabc28980f7441a91771b67b680462446637 | tar -x -C "$d"
cp control/controlws/testdata/controlws_rebase.rs "$d/crates/tailnet-recovery/tests/"
export CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR="$d/target" CARGO_BUILD_BUILD_DIR="$d/target"
(cd "$d" && cargo test --locked -p tailnet-recovery --test controlws_rebase --no-run)
export CONTROLWS_REBASE_TEST_BIN=$(find "$d/target/debug/deps" -name 'controlws_rebase-*' -type f -perm -100)
export TAILNET_RECOVERY_TEST_BIN="$d/target/debug/tailnet-recovery"
GOMAXPROCS=4 go test -p 4 -race -count=1 -run 'TestRustRebase|TestMirror' ./control/controlws
```
