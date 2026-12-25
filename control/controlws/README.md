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
The operator must compare the latest signed authority state with the basis,
include it alongside the mirror and archive, reissue (use `--rebase` when
required), publish the correction and POST it to `/v1/admin/break-glass`.
An accepted Worker broadcast, including the identical adopted bundle,
resumes Worker control. Never lower the floor. Until correction, devices
cannot enforce revocations they have not learned. If the lease lapses first,
use file import.
