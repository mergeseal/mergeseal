use ed25519_dalek::SigningKey;
use serde_json::Value;

use mergeseal::{
    action_allowed, canonical_cbor, commit_digest, decode_ac1, from_hex, inspect_ed25519,
    membership_of_proof, prove_non_inclusion_hex, revocation_root_hex, to_hex, verify_action_proof,
    verify_token, ActionKind, Issuer, IssuerKey, RequestState, VerifyOpts,
};

const GOLDEN: &str = include_str!("../../../vectors/v1.1-golden.json");

#[test]
fn golden_vectors_match_bit_for_bit() {
    let file: Value = serde_json::from_str(GOLDEN).expect("golden json");
    assert_eq!(file["surface"].as_str(), Some("v1.1"));
    for vector in file["cbor"].as_array().expect("cbor") {
        let hex = vector["hex"].as_str().expect("hex");
        let bytes = from_hex(hex).expect("cbor hex");
        let name = vector["name"].as_str().unwrap_or("cbor");
        let encoded = canonical_cbor(&bytes).unwrap_or_else(|_| panic!("cbor {name}"));
        assert_eq!(to_hex(&encoded), hex, "{}", vector["name"]);
    }
    for vector in file["ed25519"].as_array().expect("ed25519") {
        let bytes = from_hex(vector["hex"].as_str().expect("hex")).expect("ed hex");
        assert_eq!(
            inspect_ed25519(&bytes),
            Some(vector["reason"].as_str().expect("reason")),
            "{}",
            vector["name"]
        );
    }
    let certificate = &file["certificate"];
    let token = certificate["token"].as_str().expect("token");
    let decoded = decode_ac1(token).expect("ac1");
    assert_eq!(
        to_hex(&decoded),
        certificate["cborHex"].as_str().expect("cbor")
    );
    assert!(canonical_cbor(&decoded).is_ok());
    assert!(decode_ac1(&format!("{token}=")).is_none());
    assert!(decode_ac1("ac1.YQ==").is_none());
    assert!(decode_ac1("ac1.YQ ").is_none());
    let fresh = verify_token(token, &opts(2_000));
    assert_eq!(fresh.state, "fresh");
    let meet = fresh.meet.expect("certificate meet");
    assert_eq!(
        to_hex(&meet.cert_id),
        certificate["certId"].as_str().expect("id")
    );
    assert_eq!(
        to_hex(&meet.agent_id),
        certificate["agentId"].as_str().expect("agent")
    );
    assert_eq!(
        meet.score_bps,
        certificate["scoreBps"].as_u64().expect("score") as u32
    );

    let swarm_json = &file["swarm"];
    let swarm = verify_token(swarm_json["token"].as_str().expect("swarm"), &opts(2_000));
    assert_eq!(swarm.state, "fresh");
    let swarm_meet = swarm.meet.expect("swarm meet");
    assert_eq!(
        swarm_meet.hops,
        swarm_json["hops"].as_u64().expect("hops") as u32
    );
    assert_eq!(
        swarm_meet.tier,
        swarm_json["tier"].as_u64().expect("tier") as u32
    );
    assert_eq!(
        swarm_meet.capabilities,
        strings(&swarm_json["capabilities"])
    );
    assert_eq!(swarm_meet.products, strings(&swarm_json["products"]));
    assert_eq!(
        swarm_meet.usd_cap.to_string(),
        swarm_json["usdCap"].as_str().expect("usd")
    );
    assert_eq!(
        swarm_meet.fresh_until_ms.to_string(),
        swarm_json["freshUntilMs"].as_str().expect("fresh")
    );
    assert_eq!(
        swarm_meet.expires_at_ms.to_string(),
        swarm_json["expiresAtMs"].as_str().expect("exp")
    );
    assert_eq!(
        swarm_meet.score_bps,
        swarm_json["scoreBps"].as_u64().expect("score") as u32
    );

    let stale = verify_token(swarm_json["token"].as_str().expect("swarm"), &opts(4_000));
    assert_eq!(stale.state, "stale");
    let expired = verify_token(swarm_json["token"].as_str().expect("swarm"), &opts(5_500));
    assert_eq!(expired.state, "expired");
    assert!(action_allowed(RequestState::Fresh, ActionKind::Trade, true));
    assert!(!action_allowed(
        RequestState::Fresh,
        ActionKind::Trade,
        false
    ));
    assert!(!action_allowed(
        RequestState::Fresh,
        ActionKind::Cancel,
        false
    ));
    for state in [
        RequestState::Stale,
        RequestState::Expired,
        RequestState::Revoked,
        RequestState::Missing,
    ] {
        assert!(
            action_allowed(state, ActionKind::Cancel, false),
            "{state:?}"
        );
        assert!(
            action_allowed(state, ActionKind::Closeout, false),
            "{state:?}"
        );
        assert!(!action_allowed(state, ActionKind::Trade, true), "{state:?}");
    }

    let merkle = &file["merkle"];
    let members = ids(&merkle["members"]);
    assert_eq!(
        revocation_root_hex(&members).as_deref(),
        merkle["root"].as_str()
    );
    let absent = id(&merkle["absentTarget"]);
    let present = id(&merkle["presentTarget"]);
    let absent_hex = merkle["absentProofHex"].as_str().expect("proof");
    assert_eq!(
        prove_non_inclusion_hex(&members, &absent).as_deref(),
        Some(absent_hex)
    );
    let absent_bytes = from_hex(absent_hex).expect("proof bytes");
    assert!(canonical_cbor(&absent_bytes).is_ok());
    let root = id(&merkle["root"]);
    assert_eq!(membership_of_proof(&root, &absent_bytes, &absent), "absent");
    let present_proof =
        from_hex(&prove_non_inclusion_hex(&members, &present).expect("present proof"))
            .expect("present");
    assert_eq!(
        membership_of_proof(&root, &present_proof, &present),
        "present"
    );

    let pop = &file["pop"];
    let intent = from_hex(pop["intentHex"].as_str().expect("intent")).expect("intent bytes");
    assert!(canonical_cbor(&intent).is_ok());
    let salt = from_hex(pop["salt"].as_str().expect("salt")).expect("salt bytes");
    assert_eq!(
        to_hex(&commit_digest(&intent, &salt).expect("digest")),
        pop["digest"].as_str().expect("digest hex")
    );
    assert_eq!(
        to_hex(&swarm_meet.cert_id),
        pop["certId"].as_str().expect("pop cert")
    );
    let proof = verify_action_proof(
        pop["envelope"].as_str().expect("envelope"),
        &swarm_meet.agent_public_key,
        &swarm_meet.cert_id,
    );
    assert!(proof.ok, "{:?}", proof.reason);

    let revocation = &file["revocation"];
    assert_eq!(revocation["root"].as_str(), merkle["root"].as_str());
    assert_eq!(revocation["epochMs"].as_str(), Some("40"));
    let revoked = verify_token(revocation["token"].as_str().expect("revoked"), &opts(2_000));
    assert_eq!(revoked.state, "revoked");
    assert_eq!(revoked.reason, Some("revoked"));
    assert!(action_allowed(
        RequestState::Revoked,
        ActionKind::Cancel,
        false
    ));
    assert!(!action_allowed(
        RequestState::Revoked,
        ActionKind::Trade,
        false
    ));
}

#[test]
fn duplicate_revocation_ids_have_no_root() {
    let id = [7u8; 32];
    assert!(revocation_root_hex(&[id, id]).is_none());
    assert!(prove_non_inclusion_hex(&[id, id], &[8u8; 32]).is_none());
    assert!(revocation_root_hex(&[id]).is_some());
}

fn opts(now_ms: u64) -> VerifyOpts {
    let mut seed = [0u8; 32];
    seed[0] = 1;
    let key = SigningKey::from_bytes(&seed);
    VerifyOpts {
        issuers: vec![Issuer {
            id: "issuer".to_string(),
            keys: vec![IssuerKey {
                kid: "ed-1".to_string(),
                public_key: key.verifying_key().to_bytes(),
            }],
        }],
        now_ms,
        require_revocation: false,
        not_before_issued_at_ms: None,
        not_before_revocation_epoch_ms: None,
        pinned_revocation_root: None,
    }
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .expect("array")
        .iter()
        .map(|item| item.as_str().expect("text").to_string())
        .collect()
}

fn ids(value: &Value) -> Vec<[u8; 32]> {
    strings(value)
        .iter()
        .map(|hex| id(&Value::String(hex.clone())))
        .collect()
}

fn id(value: &Value) -> [u8; 32] {
    let bytes = from_hex(value.as_str().expect("hex")).expect("32");
    bytes.as_slice().try_into().expect("len")
}
