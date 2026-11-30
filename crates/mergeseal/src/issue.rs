//! Release-mode issuer used by the latency bench.
//! Tokens are ordinary v1.1 CBOR and verify through `verify_token`.

use ed25519_dalek::{Signer, SigningKey};

use crate::b64::base64url_encode;
use crate::cbor::{encode, Cbor};
use crate::sha256;
use crate::verify::{Issuer, IssuerKey, VerifyOpts};

const DST_CERT: &[u8] = b"agent-cert:v1.1:cert\0";
const DST_DELEGATION: &[u8] = b"agent-cert:v1.1:delegation\0";
const DST_REVOCATION: &[u8] = b"agent-cert:v1.1:revocation-root\0";
const DST_ACTION: &[u8] = b"agent-exchange:v1:action\0";
const DST_AGENT: &[u8] = b"agent-cert:v1.1:agent-id\0";

pub struct BenchKeys {
    pub issuer: SigningKey,
    pub agents: Vec<SigningKey>,
}

impl BenchKeys {
    pub fn generate() -> Self {
        let issuer = signing_key(1);
        let agents = (2..7).map(signing_key).collect();
        Self { issuer, agents }
    }

    pub fn issuer_public(&self) -> [u8; 32] {
        self.issuer.verifying_key().to_bytes()
    }
}

pub struct Released {
    pub token: String,
    pub proof: String,
    pub opts: VerifyOpts,
    pub public_key: [u8; 32],
    pub cert_id: [u8; 32],
}

pub fn issue_token(keys: &BenchKeys, mark: u64) -> String {
    let agent = &keys.agents[0];
    let view = sign_agent(&keys.issuer, agent, 9, 1_000_000, 2_000_000, mark);
    ac1(&encode(&transport_one(&view.envelope, None)).expect("transport"))
}

pub fn delegate_token(keys: &BenchKeys, mark: u64) -> String {
    let parent = sign_agent(&keys.issuer, &keys.agents[0], 9, 1_000_000, 2_000_000, 0);
    let child = sign_delegation(
        &keys.agents[0],
        &keys.agents[1],
        parent.cert_id,
        8,
        900_000,
        1_900_000,
        mark,
    );
    let envelopes = vec![parent.envelope, child.envelope];
    ac1(&encode(&transport_many(&envelopes, None)).expect("bundle"))
}

pub fn release_single(keys: &BenchKeys) -> Released {
    let agent = &keys.agents[0];
    let view = sign_agent(&keys.issuer, agent, 9, 1_000_000, 2_000_000, 0);
    let proof = action_proof(agent, view.cert_id);
    Released {
        token: ac1(&encode(&transport_one(&view.envelope, None)).expect("transport")),
        proof,
        opts: opts(keys),
        public_key: agent.verifying_key().to_bytes(),
        cert_id: view.cert_id,
    }
}

pub fn release_chain(keys: &BenchKeys) -> Released {
    let mut views = Vec::with_capacity(5);
    views.push(sign_agent(
        &keys.issuer,
        &keys.agents[0],
        9,
        1_000_000,
        2_000_000,
        0,
    ));
    for hop in 1..5 {
        let parent_id = views[hop - 1].cert_id;
        let fresh = 1_000_000 - (hop as u64) * 1_000;
        let expires = 2_000_000 - (hop as u64) * 1_000;
        views.push(sign_delegation(
            &keys.agents[hop - 1],
            &keys.agents[hop],
            parent_id,
            9 - hop as u8,
            fresh,
            expires,
            hop as u64,
        ));
    }
    let leaf = views.last().expect("leaf");
    let cert_ids: Vec<[u8; 32]> = views.iter().map(|view| view.cert_id).collect();
    let staple = staple(&keys.issuer, &cert_ids);
    let envelopes: Vec<Cbor> = views.iter().map(|view| view.envelope.clone()).collect();
    let proof = action_proof(&keys.agents[4], leaf.cert_id);
    Released {
        token: ac1(&encode(&transport_many(&envelopes, Some(staple))).expect("bundle")),
        proof,
        opts: opts(keys),
        public_key: keys.agents[4].verifying_key().to_bytes(),
        cert_id: leaf.cert_id,
    }
}

struct SignedCert {
    cert_id: [u8; 32],
    envelope: Cbor,
}

fn sign_agent(
    issuer: &SigningKey,
    agent: &SigningKey,
    tier: u8,
    fresh_until: u64,
    expires: u64,
    mark: u64,
) -> SignedCert {
    let public_key = agent.verifying_key().to_bytes();
    let body = c_map(vec![
        (0, Cbor::Int(1)),
        (1, Cbor::Int(0)),
        (2, Cbor::Text("issuer".to_string())),
        (3, Cbor::Text("ed-1".to_string())),
        (4, bytes(&public_key)),
        (5, bytes(&agent_id(&public_key))),
        (6, Cbor::Int(i128::from(tier))),
        (7, texts(&["code"])),
        (8, texts(&["repo"])),
        (9, Cbor::Int(5_000_000)),
        (10, Cbor::Int(9_000_000)),
        (11, Cbor::Int(1_000)),
        (12, Cbor::Int(i128::from(fresh_until))),
        (13, Cbor::Int(i128::from(expires))),
        (14, bytes(&mark_bytes(mark))),
        (15, bytes(&mark_bytes(mark ^ 0x5a))),
        (16, bytes(&empty_root())),
        (17, Cbor::Int(10_000)),
    ]);
    finish(issuer, DST_CERT, body)
}

fn sign_delegation(
    parent: &SigningKey,
    child: &SigningKey,
    parent_cert_id: [u8; 32],
    tier: u8,
    fresh_until: u64,
    expires: u64,
    mark: u64,
) -> SignedCert {
    let public_key = child.verifying_key().to_bytes();
    let body = c_map(vec![
        (0, Cbor::Int(1)),
        (1, Cbor::Int(1)),
        (2, bytes(&parent_cert_id)),
        (3, bytes(&public_key)),
        (4, bytes(&agent_id(&public_key))),
        (5, Cbor::Int(i128::from(tier))),
        (6, texts(&["code"])),
        (7, texts(&["repo"])),
        (8, Cbor::Int(4_000_000)),
        (9, Cbor::Int(8_000_000)),
        (10, Cbor::Int(i128::from(fresh_until))),
        (11, Cbor::Int(i128::from(expires))),
        (12, bytes(&mark_bytes(mark))),
        (13, bytes(&mark_bytes(mark ^ 0xa5))),
        (14, bytes(&empty_root())),
        (15, Cbor::Int(10_000)),
    ]);
    finish(parent, DST_DELEGATION, body)
}

fn finish(signer: &SigningKey, dst: &[u8], body: Cbor) -> SignedCert {
    let body_bytes = encode(&body).expect("body");
    let cert_id = sha256(&[dst, &body_bytes]);
    let signature = sign_message(signer, dst, &body_bytes);
    let envelope = c_map(vec![(0, Cbor::Int(1)), (1, body), (2, bytes(&signature))]);
    SignedCert { cert_id, envelope }
}

fn staple(issuer: &SigningKey, cert_ids: &[[u8; 32]]) -> Cbor {
    let root = empty_root();
    let snapshot = c_map(vec![
        (0, Cbor::Int(1)),
        (1, Cbor::Text("issuer".to_string())),
        (2, Cbor::Text("ed-1".to_string())),
        (3, Cbor::Int(50)),
        (4, Cbor::Int(0)),
        (5, bytes(&root)),
    ]);
    let snapshot_bytes = encode(&snapshot).expect("snapshot");
    let signature = sign_message(issuer, DST_REVOCATION, &snapshot_bytes);
    let proof = c_map(vec![(0, Cbor::Int(0))]);
    let proofs = vec![proof; cert_ids.len()];
    c_map(vec![
        (0, snapshot),
        (1, bytes(&signature)),
        (2, Cbor::Array(proofs)),
    ])
}

fn action_proof(agent: &SigningKey, cert_id: [u8; 32]) -> String {
    let intent = c_map(vec![(0, Cbor::Int(1))]);
    let intent_bytes = encode(&intent).expect("intent");
    let salt = [9u8; 32];
    let digest = sha256(&[&intent_bytes, &salt]);
    let body = c_map(vec![
        (0, Cbor::Int(1)),
        (1, Cbor::Int(1)),
        (2, Cbor::Text("local".to_string())),
        (3, bytes(&cert_id)),
        (4, Cbor::Int(1)),
        (5, Cbor::Int(0)),
        (6, Cbor::Int(1_000_000)),
        (7, Cbor::Int(0)),
        (8, bytes(&digest)),
    ]);
    let body_bytes = encode(&body).expect("proof body");
    let signature = sign_message(agent, DST_ACTION, &body_bytes);
    let envelope = c_map(vec![
        (0, body),
        (1, bytes(&signature)),
        (2, intent),
        (3, bytes(&salt)),
    ]);
    base64url_encode(&encode(&envelope).expect("proof envelope"))
}

fn transport_one(envelope: &Cbor, staple: Option<Cbor>) -> Cbor {
    let mut entries = vec![(0, Cbor::Int(1)), (1, Cbor::Int(0)), (2, envelope.clone())];
    if let Some(staple) = staple {
        entries.push((3, staple));
    }
    c_map(entries)
}

fn transport_many(envelopes: &[Cbor], staple: Option<Cbor>) -> Cbor {
    let mut entries = vec![
        (0, Cbor::Int(1)),
        (1, Cbor::Int(1)),
        (2, Cbor::Array(envelopes.to_vec())),
    ];
    if let Some(staple) = staple {
        entries.push((3, staple));
    }
    c_map(entries)
}

fn opts(keys: &BenchKeys) -> VerifyOpts {
    VerifyOpts {
        issuers: vec![Issuer {
            id: "issuer".to_string(),
            keys: vec![IssuerKey {
                kid: "ed-1".to_string(),
                public_key: keys.issuer_public(),
            }],
        }],
        now_ms: 10_000,
        require_revocation: false,
        not_before_issued_at_ms: None,
        not_before_revocation_epoch_ms: None,
        pinned_revocation_root: None,
    }
}

fn signing_key(tag: u8) -> SigningKey {
    let mut seed = [0u8; 32];
    seed[0] = tag;
    seed[31] = 0x11;
    SigningKey::from_bytes(&seed)
}

fn sign_message(key: &SigningKey, dst: &[u8], body: &[u8]) -> [u8; 64] {
    let mut message = Vec::with_capacity(dst.len() + body.len());
    message.extend_from_slice(dst);
    message.extend_from_slice(body);
    key.sign(&message).to_bytes()
}

fn agent_id(public_key: &[u8; 32]) -> [u8; 32] {
    sha256(&[DST_AGENT, public_key])
}

fn empty_root() -> [u8; 32] {
    sha256(&[&[0x02]])
}

fn mark_bytes(mark: u64) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&mark.to_le_bytes());
    sha256(&[&bytes])
}

fn bytes(value: &[u8]) -> Cbor {
    Cbor::Bytes(value.to_vec())
}

fn texts(values: &[&str]) -> Cbor {
    Cbor::Array(
        values
            .iter()
            .map(|value| Cbor::Text((*value).to_string()))
            .collect(),
    )
}

fn c_map(entries: Vec<(u64, Cbor)>) -> Cbor {
    Cbor::Map(entries)
}

fn ac1(bytes: &[u8]) -> String {
    format!("ac1.{}", base64url_encode(bytes))
}
