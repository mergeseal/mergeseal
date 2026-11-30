//! Third-party vectors in `spec/v0.2/conformance/vectors`.

use std::fs;
use std::path::PathBuf;

use serde_json::Value;

use mergeseal::{verify_commit, CommitInput, KeylessBundle, KeylessSignature, Trust};

#[test]
fn leaf_only_keyless_chain_verifies_against_external_root() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/v0.2/conformance");
    let file: Value = serde_json::from_str(
        &fs::read_to_string(root.join("vectors/valid-keyless-leaf.json")).expect("vector"),
    )
    .expect("json");
    let chain = file["input"]["bundle"]["verificationMaterial"]["certificateChain"]
        .as_array()
        .expect("chain");
    assert_eq!(chain.len(), 1);
    let result = verify_commit(&input_of(&file["input"]));
    assert!(result.accepted);
    assert_eq!(result.code, "verified");
    assert_eq!(result.mode, "keyless");
}

#[test]
fn conformance_vectors_match_the_spec() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/v0.2/conformance");
    let manifest: Value = serde_json::from_str(
        &fs::read_to_string(root.join("vectors/manifest.json")).expect("manifest"),
    )
    .expect("manifest json");
    let ids = manifest["vectors"].as_array().expect("vector list");
    assert!(ids.len() >= 8, "the suite needs the required cases");
    let mut seen = Vec::new();
    for id in ids {
        let name = id.as_str().expect("vector id");
        let path = root.join(format!("vectors/{name}.json"));
        let file: Value =
            serde_json::from_str(&fs::read_to_string(&path).expect(name)).expect(name);
        assert_eq!(file["id"].as_str(), Some(name));
        let result = verify_commit(&input_of(&file["input"]));
        let expect = &file["expect"];
        assert_eq!(
            result.accepted,
            expect["accepted"].as_bool().expect("accepted"),
            "{name}"
        );
        assert_eq!(
            result.code,
            expect["code"].as_str().expect("code"),
            "{name}"
        );
        assert_eq!(
            result.mode,
            expect["mode"].as_str().expect("mode"),
            "{name}"
        );
        seen.push(name.to_string());
    }
    let mut files = Vec::new();
    for entry in fs::read_dir(root.join("vectors")).expect("vectors") {
        let entry = entry.expect("entry");
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".json") && name != "manifest.json" {
            files.push(name.trim_end_matches(".json").to_string());
        }
    }
    files.sort();
    seen.sort();
    assert_eq!(files, seen);
}

fn input_of(value: &Value) -> CommitInput {
    let trust = match value["trust"]["mode"].as_str() {
        Some("ed25519") => Trust::Ed25519 {
            public_key: string(&value["trust"]["publicKey"]),
        },
        Some("keyless") => Trust::Keyless {
            fulcio_root_pem: string(&value["trust"]["fulcioRootPem"]),
            certificate_identity: string(&value["trust"]["certificateIdentity"]),
            certificate_oidc_issuer: string(&value["trust"]["certificateOidcIssuer"]),
        },
        Some("none") => Trust::None,
        other => panic!("trust mode {other:?}"),
    };
    CommitInput {
        now_ms: value["nowMs"].as_u64().expect("nowMs"),
        message: string(&value["message"]),
        diff: string(&value["diff"]),
        bundle: bundle_of(&value["bundle"]),
        trust,
    }
}

fn bundle_of(value: &Value) -> Option<KeylessBundle> {
    if value.is_null() {
        return None;
    }
    let signatures = value["dsseEnvelope"]["signatures"]
        .as_array()
        .expect("signatures")
        .iter()
        .map(|signature| KeylessSignature {
            key_id: string(&signature["keyid"]),
            sig: string(&signature["sig"]),
        })
        .collect();
    let chain = value["verificationMaterial"]["certificateChain"]
        .as_array()
        .expect("chain")
        .iter()
        .map(string)
        .collect();
    Some(KeylessBundle {
        media_type: string(&value["mediaType"]),
        payload_b64: string(&value["dsseEnvelope"]["payload"]),
        payload_type: string(&value["dsseEnvelope"]["payloadType"]),
        signatures,
        certificate_chain: chain,
    })
}

fn string(value: &Value) -> String {
    value.as_str().expect("string").to_string()
}
