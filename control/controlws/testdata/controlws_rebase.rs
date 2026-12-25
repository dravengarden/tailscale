// Run as a tailnet-recovery integration test in a temporary source archive.
// The two invocations share only public test data and the Go mirror snapshot.
mod common;

use common::*;
use std::{env, fs, path::PathBuf};
use tailnet_control_core::ControlError;

#[test]
fn rebase() {
    let dir = PathBuf::from(env::var_os("CONTROLWS_REBASE_DIR").unwrap());
    let mut worker = Worker::new();
    let old = worker.update_policy("0.0.0.0/0", NOW);
    let newer = worker.update_policy("100.64.0.4/32", NOW + 1);
    let hawk = Hawk::new(&delegations(2, 3, NOW));
    hawk.mirror("old", &old);
    let stale = hawk.issue(NOW + HOUR, &["--revoke", "phone"]);
    assert_eq!(
        worker.adopt(&stale, NOW + HOUR),
        Err(ControlError::RecoveryConflict("packet_filter".into()))
    );
    let snapshot = dir.join("snapshot");
    if !snapshot.exists() {
        fs::write(dir.join("old"), serde_json::to_vec(&old).unwrap()).unwrap();
        fs::write(dir.join("newer"), serde_json::to_vec(&newer).unwrap()).unwrap();
        fs::write(dir.join("stale"), serde_json::to_vec(&stale).unwrap()).unwrap();
        return;
    }
    // Keep the original archive and basis, but replace the entire --state input.
    fs::remove_file(hawk.path("mirror/old.json")).unwrap();
    for file in fs::read_dir(snapshot).unwrap() {
        let file = file.unwrap();
        fs::copy(file.path(), hawk.path("mirror").join(file.file_name())).unwrap();
    }
    let refused = hawk.run(NOW + 2 * HOUR, &[], "issue", &[]);
    assert_eq!(refused.code, 1, "{}", refused.log);
    assert!(refused.log.contains("--rebase"), "{}", refused.log);
    let fixed = hawk.issue(NOW + 2 * HOUR, &["--rebase"]);
    assert!(
        fixed
            .projection
            .payload
            .revoked_stable_ids
            .iter()
            .any(|id| id == "phone")
    );
    worker.adopt(&fixed, NOW + 2 * HOUR).unwrap();
    assert_eq!(worker.state.packet_filter, newer.payload.packet_filter);
    fs::write(dir.join("fixed"), serde_json::to_vec(&fixed).unwrap()).unwrap();
}
