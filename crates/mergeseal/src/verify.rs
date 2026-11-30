use std::collections::BTreeMap;

use crate::b64::base64url_decode_strict;
use crate::cbor::{decode, encode, Cbor};
use crate::ed25519::{public_key_ok, verify_many, verify_strict};
use crate::merkle::membership_of_proof;
use crate::{decode_ac1, fixed32, fixed64, sha256};

const DST_CERT: &[u8] = b"agent-cert:v1.1:cert\0";
const DST_DELEGATION: &[u8] = b"agent-cert:v1.1:delegation\0";
const DST_REVOCATION: &[u8] = b"agent-cert:v1.1:revocation-root\0";
const DST_ACTION: &[u8] = b"agent-exchange:v1:action\0";
const DST_AGENT: &[u8] = b"agent-cert:v1.1:agent-id\0";
const DST_SWARM: &[u8] = b"agent-cert:v1.1:swarm-id\0";
const MAX_CERT: usize = 4096;
const MAX_BUNDLE: usize = 16384;
const MAX_CHAIN: usize = 5;
const MAX_CAPS: usize = 32;
const MAX_PRODUCTS: usize = 64;

#[derive(Clone, Debug)]
pub struct IssuerKey {
    pub kid: String,
    pub public_key: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct Issuer {
    pub id: String,
    pub keys: Vec<IssuerKey>,
}

#[derive(Clone, Debug)]
pub struct VerifyOpts {
    pub issuers: Vec<Issuer>,
    pub now_ms: u64,
    pub require_revocation: bool,
    pub not_before_issued_at_ms: Option<u64>,
    pub not_before_revocation_epoch_ms: Option<u64>,
    pub pinned_revocation_root: Option<[u8; 32]>,
}

#[derive(Clone, Debug)]
pub struct Meet {
    pub hops: u32,
    pub tier: u32,
    pub capabilities: Vec<String>,
    pub products: Vec<String>,
    pub usd_cap: u128,
    pub notional_cap: u128,
    pub fresh_until_ms: u64,
    pub expires_at_ms: u64,
    pub issued_at_ms: u64,
    pub score_bps: u32,
    pub cert_id: [u8; 32],
    pub agent_id: [u8; 32],
    pub agent_public_key: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct Outcome {
    pub ok: bool,
    pub state: &'static str,
    pub reason: Option<&'static str>,
    pub meet: Option<Meet>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActionKind {
    Trade,
    Cancel,
    Closeout,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestState {
    Fresh,
    Stale,
    Expired,
    Revoked,
    Missing,
    Rejected,
}

#[derive(Clone, Debug)]
pub struct ProofCheck {
    pub ok: bool,
    pub reason: Option<&'static str>,
}

struct Cert {
    issuer_id: String,
    issuer_key_id: String,
    parent_cert_id: [u8; 32],
    agent_public_key: [u8; 32],
    agent_id: [u8; 32],
    tier: u8,
    capabilities: Vec<String>,
    products: Vec<String>,
    usd_cap: u128,
    notional_cap: u128,
    issued_at_ms: u64,
    fresh_until_ms: u64,
    expires_at_ms: u64,
    behavior_score_bps: u32,
    cert_id: [u8; 32],
    signature: [u8; 64],
    body: Vec<u8>,
    kind: u8,
}

struct Staple {
    issuer_id: String,
    issuer_key_id: String,
    epoch_ms: u64,
    leaf_count: u64,
    root: [u8; 32],
    signature: [u8; 64],
    body: Vec<u8>,
    proofs: Vec<Cbor>,
}

enum Revocation {
    Skip,
    Revoked,
    Checked { epoch_ms: u64, root: [u8; 32] },
}

pub fn verify_token(token: &str, opts: &VerifyOpts) -> Outcome {
    let Some(bytes) = decode_ac1(token) else {
        return rejected("malformed");
    };
    let Some((certs, staple)) = parse_transport(&bytes) else {
        return rejected("malformed");
    };
    if let Some(fast) = verify_fast(&certs, staple.as_ref(), opts) {
        return fast;
    }
    let chain = match check_chain(&certs, opts) {
        Ok(chain) => chain,
        Err(reason) => return rejected(reason),
    };
    match check_revocation(staple.as_ref(), &chain.root_issuer, &certs, opts, false) {
        Err(reason) => rejected(reason),
        Ok(Revocation::Revoked) => outcome(false, "revoked", Some("revoked"), Some(chain.meet)),
        Ok(revocation) => resolve_freshness(chain.meet, revocation, opts),
    }
}

fn verify_fast(certs: &[Cert], staple: Option<&Staple>, opts: &VerifyOpts) -> Option<Outcome> {
    let root = certs.first()?;
    if root.kind != 0 || certs.iter().skip(1).any(|cert| cert.kind != 1) {
        return None;
    }
    let issuer_key = find_issuer(opts, &root.issuer_id, &root.issuer_key_id)?;
    let staple_key = if let Some(staple) = staple {
        if staple.issuer_id != root.issuer_id || staple.proofs.len() != certs.len() {
            return None;
        }
        find_issuer(opts, &staple.issuer_id, &staple.issuer_key_id)?
    } else if opts.require_revocation {
        return None;
    } else {
        issuer_key
    };
    if !release_signatures_ok(certs, staple, issuer_key, staple_key) {
        return None;
    }
    let chain = match finish_chain(certs) {
        Ok(chain) => chain,
        Err(reason) => return Some(rejected(reason)),
    };
    let revocation = match check_revocation(staple, &chain.root_issuer, certs, opts, true) {
        Ok(value) => value,
        Err(reason) => return Some(rejected(reason)),
    };
    Some(match revocation {
        Revocation::Revoked => outcome(false, "revoked", Some("revoked"), Some(chain.meet)),
        other => resolve_freshness(chain.meet, other, opts),
    })
}

fn release_signatures_ok(
    certs: &[Cert],
    staple: Option<&Staple>,
    issuer_key: &[u8; 32],
    staple_key: &[u8; 32],
) -> bool {
    let mut messages = Vec::with_capacity(certs.len() + 1);
    messages.push(prefixed(DST_CERT, &certs[0].body));
    for cert in certs.iter().skip(1) {
        messages.push(prefixed(DST_DELEGATION, &cert.body));
    }
    let mut keys = Vec::with_capacity(certs.len() + 1);
    let mut signatures = Vec::with_capacity(certs.len() + 1);
    keys.push(*issuer_key);
    signatures.push(certs[0].signature);
    for index in 1..certs.len() {
        keys.push(certs[index - 1].agent_public_key);
        signatures.push(certs[index].signature);
    }
    if let Some(staple) = staple {
        messages.push(prefixed(DST_REVOCATION, &staple.body));
        keys.push(*staple_key);
        signatures.push(staple.signature);
    }
    let views: Vec<&[u8]> = messages.iter().map(Vec::as_slice).collect();
    verify_many(&keys, &views, &signatures)
}

fn prefixed(dst: &[u8], body: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(dst.len() + body.len());
    message.extend_from_slice(dst);
    message.extend_from_slice(body);
    message
}

pub fn cert_blocks_action(state: RequestState, action: ActionKind) -> bool {
    if state == RequestState::Fresh {
        return false;
    }
    let reducing = matches!(action, ActionKind::Cancel | ActionKind::Closeout);
    let open = matches!(
        state,
        RequestState::Stale | RequestState::Expired | RequestState::Revoked | RequestState::Missing
    );
    !(reducing && open)
}

pub fn action_allowed(state: RequestState, action: ActionKind, proof_ok: bool) -> bool {
    let blocked = cert_blocks_action(state, action);
    let bypass = !blocked
        && state != RequestState::Fresh
        && matches!(
            state,
            RequestState::Stale
                | RequestState::Expired
                | RequestState::Revoked
                | RequestState::Missing
        );
    if blocked {
        return false;
    }
    if bypass {
        return true;
    }
    proof_ok
}

pub fn commit_digest(intent_cbor: &[u8], salt: &[u8]) -> Option<[u8; 32]> {
    if salt.len() != 32 {
        return None;
    }
    Some(sha256(&[intent_cbor, salt]))
}

pub fn verify_action_proof(
    envelope: &str,
    public_key: &[u8; 32],
    cert_id: &[u8; 32],
) -> ProofCheck {
    let Some(raw) = base64url_decode_strict(envelope) else {
        return proof_fail("malformed");
    };
    let Ok(decoded) = decode(&raw) else {
        return proof_fail("malformed");
    };
    let Some(map) = read_map(&decoded, &[0, 1, 2, 3], &[0, 1, 2, 3]) else {
        return proof_fail("malformed");
    };
    let Some(body) = map.get(&0) else {
        return proof_fail("malformed");
    };
    let Some(signature) = map.get(&1).and_then(|value| as_bytes(value, 64)) else {
        return proof_fail("malformed");
    };
    let Some(intent) = map.get(&2) else {
        return proof_fail("malformed");
    };
    let Some(salt) = map.get(&3).and_then(|value| as_bytes(value, 32)) else {
        return proof_fail("malformed");
    };
    let Some(fields) = read_proof_body(body) else {
        return proof_fail("malformed");
    };
    let Ok(body_bytes) = encode(body) else {
        return proof_fail("malformed");
    };
    let Ok(intent_bytes) = encode(intent) else {
        return proof_fail("malformed");
    };
    let Some(digest) = commit_digest(&intent_bytes, &salt) else {
        return proof_fail("malformed");
    };
    if digest != fields.digest || fields.cert_id != *cert_id {
        return proof_fail("bad_proof");
    }
    if !signed(public_key, DST_ACTION, &body_bytes, &signature) {
        return proof_fail("bad_signature");
    }
    if fields.lane != lane_of(fields.action) {
        return proof_fail("wrong_lane");
    }
    ProofCheck {
        ok: true,
        reason: None,
    }
}

fn check_chain(certs: &[Cert], opts: &VerifyOpts) -> Result<ChainOk, &'static str> {
    let Some(root) = certs.first() else {
        return Err("malformed");
    };
    if root.kind != 0 || certs.iter().skip(1).any(|cert| cert.kind != 1) {
        return Err("malformed");
    }
    let Some(issuer_key) = find_issuer(opts, &root.issuer_id, &root.issuer_key_id) else {
        return Err("untrusted_issuer");
    };
    if !signed(issuer_key, DST_CERT, &root.body, &root.signature) {
        return Err("bad_signature");
    }
    if duplicate_ids(certs) {
        return Err(duplicate_reason(certs));
    }
    for index in 1..certs.len() {
        let parent = &certs[index - 1];
        let child = &certs[index];
        if !signed(
            &parent.agent_public_key,
            DST_DELEGATION,
            &child.body,
            &child.signature,
        ) {
            return Err("bad_signature");
        }
        if child.parent_cert_id != parent.cert_id {
            return Err("malformed");
        }
        if !attenuated(parent, child) {
            return Err("attenuation");
        }
    }
    finish_chain(certs)
}

fn finish_chain(certs: &[Cert]) -> Result<ChainOk, &'static str> {
    let root = &certs[0];
    if duplicate_ids(certs) {
        return Err(duplicate_reason(certs));
    }
    for index in 1..certs.len() {
        let parent = &certs[index - 1];
        let child = &certs[index];
        if child.parent_cert_id != parent.cert_id {
            return Err("malformed");
        }
        if !attenuated(parent, child) {
            return Err("attenuation");
        }
    }
    for cert in certs {
        if !public_key_ok(&cert.agent_public_key) {
            return Err("bad_signature");
        }
        if sha256(&[DST_AGENT, &cert.agent_public_key]) != cert.agent_id {
            return Err("malformed");
        }
    }
    Ok(ChainOk {
        meet: meet_of(certs),
        root_issuer: root.issuer_id.clone(),
    })
}

struct ChainOk {
    meet: Meet,
    root_issuer: String,
}

fn duplicate_ids(certs: &[Cert]) -> bool {
    for index in 0..certs.len() {
        for earlier in 0..index {
            if certs[index].cert_id == certs[earlier].cert_id
                || certs[index].agent_id == certs[earlier].agent_id
            {
                return true;
            }
        }
    }
    false
}

fn duplicate_reason(certs: &[Cert]) -> &'static str {
    for index in 0..certs.len() {
        for earlier in 0..index {
            if certs[index].cert_id == certs[earlier].cert_id {
                return "duplicate";
            }
            if certs[index].agent_id == certs[earlier].agent_id {
                return "cycle";
            }
        }
    }
    "malformed"
}

fn attenuated(parent: &Cert, child: &Cert) -> bool {
    child.tier <= parent.tier
        && is_subset(&child.capabilities, &parent.capabilities)
        && is_subset(&child.products, &parent.products)
        && child.usd_cap <= parent.usd_cap
        && child.notional_cap <= parent.notional_cap
        && child.fresh_until_ms <= parent.fresh_until_ms
        && child.expires_at_ms <= parent.expires_at_ms
}

fn meet_of(certs: &[Cert]) -> Meet {
    let root = &certs[0];
    let mut tier = root.tier;
    let mut capabilities = root.capabilities.clone();
    let mut products = root.products.clone();
    let mut usd_cap = root.usd_cap;
    let mut notional_cap = root.notional_cap;
    let mut fresh_until_ms = root.fresh_until_ms;
    let mut expires_at_ms = root.expires_at_ms;
    let mut score = root.behavior_score_bps;
    let mut agent_ids = Vec::new();
    for cert in certs {
        tier = tier.min(cert.tier);
        capabilities = intersect(&capabilities, &cert.capabilities);
        products = intersect(&products, &cert.products);
        usd_cap = usd_cap.min(cert.usd_cap);
        notional_cap = notional_cap.min(cert.notional_cap);
        fresh_until_ms = fresh_until_ms.min(cert.fresh_until_ms);
        expires_at_ms = expires_at_ms.min(cert.expires_at_ms);
        score = score.min(cert.behavior_score_bps);
        agent_ids.push(cert.agent_id);
    }
    let leaf = certs.last().unwrap_or(root);
    let swarm_items: Vec<Cbor> = agent_ids
        .iter()
        .map(|id| Cbor::Bytes(id.to_vec()))
        .collect();
    let swarm_bytes = encode(&Cbor::Array(swarm_items)).unwrap_or_default();
    let _swarm_id = sha256(&[DST_SWARM, &swarm_bytes]);
    Meet {
        hops: (certs.len() - 1) as u32,
        tier: u32::from(tier),
        capabilities,
        products,
        usd_cap,
        notional_cap,
        fresh_until_ms,
        expires_at_ms,
        issued_at_ms: root.issued_at_ms,
        score_bps: score,
        cert_id: leaf.cert_id,
        agent_id: leaf.agent_id,
        agent_public_key: leaf.agent_public_key,
    }
}

fn check_revocation(
    staple: Option<&Staple>,
    issuer_id: &str,
    certs: &[Cert],
    opts: &VerifyOpts,
    signature_checked: bool,
) -> Result<Revocation, &'static str> {
    let Some(staple) = staple else {
        if opts.require_revocation {
            return Err("revocation_missing");
        }
        return Ok(Revocation::Skip);
    };
    if staple.issuer_id != issuer_id || staple.proofs.len() != certs.len() {
        return Err("malformed");
    }
    if !signature_checked {
        let Some(key) = find_issuer(opts, &staple.issuer_id, &staple.issuer_key_id) else {
            return Err("untrusted_issuer");
        };
        if !signed(key, DST_REVOCATION, &staple.body, &staple.signature) {
            return Err("bad_signature");
        }
    }
    for (cert, proof) in certs.iter().zip(staple.proofs.iter()) {
        let Some(leaf_count) = proof_leaf_count(proof) else {
            return Err("malformed");
        };
        if leaf_count != staple.leaf_count {
            return Err("malformed");
        }
        let Ok(encoded) = encode(proof) else {
            return Err("malformed");
        };
        match membership_of_proof(&staple.root, &encoded, &cert.cert_id) {
            "invalid" => return Err("malformed"),
            "present" => return Ok(Revocation::Revoked),
            _ => {}
        }
    }
    Ok(Revocation::Checked {
        epoch_ms: staple.epoch_ms,
        root: staple.root,
    })
}

fn resolve_freshness(meet: Meet, revocation: Revocation, opts: &VerifyOpts) -> Outcome {
    if opts.now_ms >= meet.expires_at_ms {
        return outcome(false, "expired", Some("expired"), Some(meet));
    }
    if opts.now_ms >= meet.fresh_until_ms {
        return outcome(false, "stale", Some("stale"), Some(meet));
    }
    if opts
        .not_before_issued_at_ms
        .is_some_and(|pin| meet.issued_at_ms < pin)
    {
        return outcome(false, "rejected", Some("timestamp_downgrade"), Some(meet));
    }
    if let Revocation::Checked { epoch_ms, root } = revocation {
        let older = opts
            .not_before_revocation_epoch_ms
            .is_some_and(|pin| epoch_ms < pin);
        let replaced = match (
            opts.not_before_revocation_epoch_ms,
            opts.pinned_revocation_root,
        ) {
            (Some(pin), Some(pinned)) => epoch_ms == pin && root != pinned,
            _ => false,
        };
        if older || replaced {
            return outcome(false, "rejected", Some("timestamp_downgrade"), Some(meet));
        }
    }
    outcome(true, "fresh", None, Some(meet))
}

fn parse_transport(bytes: &[u8]) -> Option<(Vec<Cert>, Option<Staple>)> {
    if bytes.len() > MAX_BUNDLE {
        return None;
    }
    let value = decode(bytes).ok()?;
    let encoded = encode(&value).ok()?;
    if encoded.as_slice() != bytes {
        return None;
    }
    let map = read_map(&value, &[0, 1, 2, 3], &[0, 1, 2])?;
    if as_u64(map.get(&0)?)? != 1 {
        return None;
    }
    let kind = as_u64(map.get(&1)?)?;
    let content = map.get(&2)?;
    let envelopes: Vec<&Cbor> = if kind == 0 {
        vec![content]
    } else if kind == 1 {
        let Cbor::Array(items) = content else {
            return None;
        };
        if items.len() < 2 || items.len() > MAX_CHAIN {
            return None;
        }
        items.iter().collect()
    } else {
        return None;
    };
    let limit = if kind == 0 { MAX_CERT } else { MAX_BUNDLE };
    if bytes.len() > limit {
        return None;
    }
    let mut certs = Vec::new();
    for envelope in envelopes {
        let encoded_envelope = encode(envelope).ok()?;
        if encoded_envelope.len() > MAX_CERT {
            return None;
        }
        certs.push(parse_envelope(envelope)?);
    }
    if !map.contains_key(&3) {
        return Some((certs, None));
    }
    Some((certs, Some(parse_staple(map.get(&3)?)?)))
}

fn parse_envelope(value: &Cbor) -> Option<Cert> {
    let map = read_map(value, &[0, 1, 2], &[0, 1, 2])?;
    if as_u64(map.get(&0)?)? != 1 {
        return None;
    }
    let body = map.get(&1)?;
    let signature = fixed64(&as_bytes(map.get(&2)?, 64)?)?;
    let body_bytes = encode(body).ok()?;
    parse_body(body, body_bytes, signature)
}

fn parse_body(body: &Cbor, body_bytes: Vec<u8>, signature: [u8; 64]) -> Option<Cert> {
    let kind = as_u64(map_value(body, 1)?)?;
    if kind == 0 {
        return parse_agent(body, body_bytes, signature);
    }
    if kind == 1 {
        return parse_delegation(body, body_bytes, signature);
    }
    None
}

fn parse_agent(body: &Cbor, body_bytes: Vec<u8>, signature: [u8; 64]) -> Option<Cert> {
    let map = read_map(
        body,
        &(0..18).collect::<Vec<_>>(),
        &(0..18).collect::<Vec<_>>(),
    )?;
    if as_u64(map.get(&0)?)? != 1 || as_u64(map.get(&1)?)? != 0 {
        return None;
    }
    let issuer_id = as_text(map.get(&2)?)?;
    let issuer_key_id = as_text(map.get(&3)?)?;
    if !is_token(issuer_id) || !is_token(issuer_key_id) {
        return None;
    }
    let shared = read_shared(&map, 4)?;
    let issued_at_ms = as_u64(map.get(&11)?)?;
    let fresh_until_ms = as_u64(map.get(&12)?)?;
    let expires_at_ms = as_u64(map.get(&13)?)?;
    let tail = read_tail(&map, 14)?;
    if issued_at_ms > fresh_until_ms
        || fresh_until_ms > expires_at_ms
        || issued_at_ms >= expires_at_ms
    {
        return None;
    }
    Some(finish_cert(
        shared,
        CertTail {
            kind: 0,
            issuer_id: issuer_id.to_string(),
            issuer_key_id: issuer_key_id.to_string(),
            parent_cert_id: [0; 32],
            issued_at_ms,
            fresh_until_ms,
            expires_at_ms,
            behavior_score_bps: tail,
            cert_id: sha256(&[DST_CERT, &body_bytes]),
            signature,
            body: body_bytes,
        },
    ))
}

fn parse_delegation(body: &Cbor, body_bytes: Vec<u8>, signature: [u8; 64]) -> Option<Cert> {
    let keys: Vec<u64> = (0..16).collect();
    let map = read_map(body, &keys, &keys)?;
    if as_u64(map.get(&0)?)? != 1 || as_u64(map.get(&1)?)? != 1 {
        return None;
    }
    let parent_cert_id = fixed32(&as_bytes(map.get(&2)?, 32)?)?;
    let shared = read_shared(&map, 3)?;
    let fresh_until_ms = as_u64(map.get(&10)?)?;
    let expires_at_ms = as_u64(map.get(&11)?)?;
    let tail = read_tail(&map, 12)?;
    if fresh_until_ms > expires_at_ms {
        return None;
    }
    Some(finish_cert(
        shared,
        CertTail {
            kind: 1,
            issuer_id: String::new(),
            issuer_key_id: String::new(),
            parent_cert_id,
            issued_at_ms: 0,
            fresh_until_ms,
            expires_at_ms,
            behavior_score_bps: tail,
            cert_id: sha256(&[DST_DELEGATION, &body_bytes]),
            signature,
            body: body_bytes,
        },
    ))
}

struct CertTail {
    kind: u8,
    issuer_id: String,
    issuer_key_id: String,
    parent_cert_id: [u8; 32],
    issued_at_ms: u64,
    fresh_until_ms: u64,
    expires_at_ms: u64,
    behavior_score_bps: u32,
    cert_id: [u8; 32],
    signature: [u8; 64],
    body: Vec<u8>,
}

fn finish_cert(shared: Shared, tail: CertTail) -> Cert {
    Cert {
        kind: tail.kind,
        issuer_id: tail.issuer_id,
        issuer_key_id: tail.issuer_key_id,
        parent_cert_id: tail.parent_cert_id,
        agent_public_key: shared.agent_public_key,
        agent_id: shared.agent_id,
        tier: shared.tier,
        capabilities: shared.capabilities,
        products: shared.products,
        usd_cap: shared.usd_cap,
        notional_cap: shared.notional_cap,
        issued_at_ms: tail.issued_at_ms,
        fresh_until_ms: tail.fresh_until_ms,
        expires_at_ms: tail.expires_at_ms,
        behavior_score_bps: tail.behavior_score_bps,
        cert_id: tail.cert_id,
        signature: tail.signature,
        body: tail.body,
    }
}

struct Shared {
    agent_public_key: [u8; 32],
    agent_id: [u8; 32],
    tier: u8,
    capabilities: Vec<String>,
    products: Vec<String>,
    usd_cap: u128,
    notional_cap: u128,
}

fn read_shared(map: &BTreeMap<u64, &Cbor>, start: u64) -> Option<Shared> {
    let agent_public_key = fixed32(&as_bytes(map.get(&start)?, 32)?)?;
    let agent_id = fixed32(&as_bytes(map.get(&(start + 1))?, 32)?)?;
    let tier = as_u64(map.get(&(start + 2))?)?;
    if tier > 255 {
        return None;
    }
    let capabilities = read_tokens(map.get(&(start + 3))?, MAX_CAPS)?;
    let products = read_tokens(map.get(&(start + 4))?, MAX_PRODUCTS)?;
    let usd_cap = decode_amount(map.get(&(start + 5))?)?;
    let notional_cap = decode_amount(map.get(&(start + 6))?)?;
    Some(Shared {
        agent_public_key,
        agent_id,
        tier: tier as u8,
        capabilities,
        products,
        usd_cap,
        notional_cap,
    })
}

fn read_tail(map: &BTreeMap<u64, &Cbor>, start: u64) -> Option<u32> {
    as_bytes(map.get(&start)?, 32)?;
    as_bytes(map.get(&(start + 1))?, 32)?;
    as_bytes(map.get(&(start + 2))?, 32)?;
    let score = as_u64(map.get(&(start + 3))?)?;
    if score > 10_000 {
        return None;
    }
    Some(score as u32)
}

fn parse_staple(value: &Cbor) -> Option<Staple> {
    let map = read_map(value, &[0, 1, 2], &[0, 1, 2])?;
    let snapshot = map.get(&0)?;
    let signature = fixed64(&as_bytes(map.get(&1)?, 64)?)?;
    let Cbor::Array(items) = map.get(&2)? else {
        return None;
    };
    let body = encode(snapshot).ok()?;
    let fields = read_map(
        snapshot,
        &(0..6).collect::<Vec<_>>(),
        &(0..6).collect::<Vec<_>>(),
    )?;
    if as_u64(fields.get(&0)?)? != 1 {
        return None;
    }
    let issuer_id = as_text(fields.get(&1)?)?;
    let issuer_key_id = as_text(fields.get(&2)?)?;
    if !is_token(issuer_id) || !is_token(issuer_key_id) {
        return None;
    }
    Some(Staple {
        issuer_id: issuer_id.to_string(),
        issuer_key_id: issuer_key_id.to_string(),
        epoch_ms: as_u64(fields.get(&3)?)?,
        leaf_count: as_u64(fields.get(&4)?)?,
        root: fixed32(&as_bytes(fields.get(&5)?, 32)?)?,
        signature,
        body,
        proofs: items.clone(),
    })
}

struct ProofFields {
    cert_id: [u8; 32],
    lane: u64,
    action: u64,
    digest: [u8; 32],
}

fn read_proof_body(body: &Cbor) -> Option<ProofFields> {
    let keys: Vec<u64> = (0..9).collect();
    let map = read_map(body, &keys, &keys)?;
    if as_u64(map.get(&0)?)? != 1 {
        return None;
    }
    let venue = as_text(map.get(&2)?)?;
    if !is_token(venue) {
        return None;
    }
    let lane = as_u64(map.get(&5)?)?;
    let action = as_u64(map.get(&7)?)?;
    if lane > 1 || action > 2 {
        return None;
    }
    Some(ProofFields {
        cert_id: fixed32(&as_bytes(map.get(&3)?, 32)?)?,
        lane,
        action,
        digest: fixed32(&as_bytes(map.get(&8)?, 32)?)?,
    })
}

fn proof_leaf_count(value: &Cbor) -> Option<u64> {
    let map = read_map(value, &[0, 1, 2], &[0])?;
    as_u64(map.get(&0)?)
}

fn lane_of(action: u64) -> u64 {
    if action == 0 {
        0
    } else {
        1
    }
}

fn decode_amount(value: &Cbor) -> Option<u128> {
    match value {
        Cbor::Int(integer) => {
            if *integer < i128::from(i64::MIN) || *integer > i128::from(i64::MAX) || *integer < 0 {
                return None;
            }
            Some(*integer as u128)
        }
        Cbor::Array(items) if items.len() == 2 => {
            let hi = as_i64(items.first()?)?;
            let lo = as_u64(items.get(1)?)?;
            let joined = (i128::from(hi) << 64).checked_add(i128::from(lo))?;
            if (i128::from(i64::MIN)..=i128::from(i64::MAX)).contains(&joined) || joined < 0 {
                return None;
            }
            Some(joined as u128)
        }
        _ => None,
    }
}

fn read_tokens(value: &Cbor, max: usize) -> Option<Vec<String>> {
    let Cbor::Array(items) = value else {
        return None;
    };
    if items.len() > max {
        return None;
    }
    let mut tokens = Vec::new();
    for item in items {
        let text = as_text(item)?;
        if !is_token(text) {
            return None;
        }
        tokens.push(text.to_string());
    }
    for index in 1..tokens.len() {
        if tokens[index - 1] >= tokens[index] {
            return None;
        }
    }
    Some(tokens)
}

fn is_token(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
}

fn intersect(left: &[String], right: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut right_index = 0;
    for item in left {
        while right_index < right.len() && right[right_index].as_str() < item.as_str() {
            right_index += 1;
        }
        if right_index < right.len() && right[right_index] == *item {
            out.push(item.clone());
            right_index += 1;
        }
    }
    out
}

fn is_subset(child: &[String], parent: &[String]) -> bool {
    let mut parent_index = 0;
    for item in child {
        while parent_index < parent.len() && parent[parent_index].as_str() < item.as_str() {
            parent_index += 1;
        }
        if parent_index >= parent.len() || parent[parent_index] != *item {
            return false;
        }
    }
    true
}

fn find_issuer<'a>(opts: &'a VerifyOpts, issuer_id: &str, kid: &str) -> Option<&'a [u8; 32]> {
    for issuer in &opts.issuers {
        if issuer.id != issuer_id {
            continue;
        }
        for key in &issuer.keys {
            if key.kid == kid {
                return Some(&key.public_key);
            }
        }
    }
    None
}

fn signed(public_key: &[u8], dst: &[u8], body: &[u8], signature: &[u8]) -> bool {
    let mut message = Vec::with_capacity(dst.len() + body.len());
    message.extend_from_slice(dst);
    message.extend_from_slice(body);
    verify_strict(public_key, &message, signature)
}

fn map_value(body: &Cbor, key: u64) -> Option<&Cbor> {
    let Cbor::Map(entries) = body else {
        return None;
    };
    entries
        .iter()
        .find(|(entry, _)| *entry == key)
        .map(|(_, value)| value)
}

fn read_map<'a>(
    value: &'a Cbor,
    allowed: &[u64],
    required: &[u64],
) -> Option<BTreeMap<u64, &'a Cbor>> {
    let Cbor::Map(entries) = value else {
        return None;
    };
    let mut out = BTreeMap::new();
    for (key, item) in entries {
        if !allowed.contains(key) || out.contains_key(key) {
            return None;
        }
        out.insert(*key, item);
    }
    if required.iter().any(|key| !out.contains_key(key)) {
        return None;
    }
    Some(out)
}

fn as_u64(value: &Cbor) -> Option<u64> {
    let Cbor::Int(integer) = value else {
        return None;
    };
    if *integer < 0 || *integer > i128::from(u64::MAX) {
        return None;
    }
    Some(*integer as u64)
}

fn as_i64(value: &Cbor) -> Option<i64> {
    let Cbor::Int(integer) = value else {
        return None;
    };
    if *integer < i128::from(i64::MIN) || *integer > i128::from(i64::MAX) {
        return None;
    }
    Some(*integer as i64)
}

fn as_text(value: &Cbor) -> Option<&str> {
    let Cbor::Text(text) = value else {
        return None;
    };
    Some(text)
}

fn as_bytes(value: &Cbor, length: usize) -> Option<Vec<u8>> {
    let Cbor::Bytes(bytes) = value else {
        return None;
    };
    if bytes.len() != length {
        return None;
    }
    Some(bytes.clone())
}

fn rejected(reason: &'static str) -> Outcome {
    outcome(false, "rejected", Some(reason), None)
}

fn outcome(
    ok: bool,
    state: &'static str,
    reason: Option<&'static str>,
    meet: Option<Meet>,
) -> Outcome {
    Outcome {
        ok,
        state,
        reason,
        meet,
    }
}

fn proof_fail(reason: &'static str) -> ProofCheck {
    ProofCheck {
        ok: false,
        reason: Some(reason),
    }
}
