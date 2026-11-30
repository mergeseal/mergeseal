use crate::cbor::{decode, encode, Cbor};
use crate::{sha256, to_hex};

#[derive(Clone, Debug)]
enum Step {
    Carry,
    Sibling { side: u8, hash: [u8; 32] },
}

#[derive(Clone, Debug)]
struct ProofNode {
    index: u64,
    cert_id: [u8; 32],
    steps: Vec<Step>,
}

#[derive(Clone, Debug)]
struct NonInclusion {
    leaf_count: u64,
    pred: Option<ProofNode>,
    succ: Option<ProofNode>,
}

pub fn revocation_root_hex(ids: &[[u8; 32]]) -> Option<String> {
    Some(to_hex(&revocation_root(ids)?))
}

pub fn prove_non_inclusion_hex(ids: &[[u8; 32]], target: &[u8; 32]) -> Option<String> {
    let proof = prove_boundary(ids, target)?;
    Some(to_hex(
        &encode(&encode_proof(&proof)).expect("proof encodes"),
    ))
}

pub fn membership_of_proof(root: &[u8; 32], proof_cbor: &[u8], target: &[u8; 32]) -> &'static str {
    let Ok(value) = decode(proof_cbor) else {
        return "invalid";
    };
    let Some(proof) = decode_proof(&value) else {
        return "invalid";
    };
    evaluate(root, &proof, target)
}

fn revocation_root(ids: &[[u8; 32]]) -> Option<[u8; 32]> {
    let sorted = sorted_ids(ids)?;
    let leaves: Vec<[u8; 32]> = sorted.iter().map(revocation_leaf).collect();
    Some(fold(&leaves))
}

fn prove_boundary(ids: &[[u8; 32]], target: &[u8; 32]) -> Option<NonInclusion> {
    let sorted = sorted_ids(ids)?;
    let leaves: Vec<[u8; 32]> = sorted.iter().map(revocation_leaf).collect();
    let mut low = 0usize;
    let mut high = sorted.len();
    while low < high {
        let mid = (low + high) >> 1;
        if sorted[mid].as_slice() < target {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    Some(NonInclusion {
        leaf_count: sorted.len() as u64,
        pred: if low > 0 {
            Some(node_at(&sorted, &leaves, low - 1))
        } else {
            None
        },
        succ: if low < sorted.len() {
            Some(node_at(&sorted, &leaves, low))
        } else {
            None
        },
    })
}

fn evaluate(root: &[u8; 32], proof: &NonInclusion, target: &[u8; 32]) -> &'static str {
    if proof.leaf_count == 0 {
        if proof.pred.is_some() || proof.succ.is_some() {
            return "invalid";
        }
        return if root == &empty_root() {
            "absent"
        } else {
            "invalid"
        };
    }
    if let Some(pred) = &proof.pred {
        if !valid_node(root, proof.leaf_count, pred) {
            return "invalid";
        }
    }
    if let Some(succ) = &proof.succ {
        if !valid_node(root, proof.leaf_count, succ) {
            return "invalid";
        }
    }
    if proof
        .pred
        .as_ref()
        .is_some_and(|node| node.cert_id == *target)
        || proof
            .succ
            .as_ref()
            .is_some_and(|node| node.cert_id == *target)
    {
        return "present";
    }
    match (&proof.pred, &proof.succ) {
        (None, None) => "invalid",
        (None, Some(succ)) => {
            if succ.index != 0 {
                "invalid"
            } else if target.as_slice() < succ.cert_id.as_slice() {
                "absent"
            } else {
                "invalid"
            }
        }
        (Some(pred), None) => {
            if pred.index != proof.leaf_count - 1 {
                "invalid"
            } else if pred.cert_id.as_slice() < target {
                "absent"
            } else {
                "invalid"
            }
        }
        (Some(pred), Some(succ)) => {
            if succ.index != pred.index + 1 {
                return "invalid";
            }
            if pred.cert_id.as_slice() < target && target.as_slice() < succ.cert_id.as_slice() {
                "absent"
            } else {
                "invalid"
            }
        }
    }
}

fn sorted_ids(ids: &[[u8; 32]]) -> Option<Vec<[u8; 32]>> {
    let mut sorted = ids.to_vec();
    sorted.sort();
    if sorted.windows(2).any(|pair| pair[0] == pair[1]) {
        return None;
    }
    Some(sorted)
}

fn node_at(ids: &[[u8; 32]], leaves: &[[u8; 32]], index: usize) -> ProofNode {
    ProofNode {
        index: index as u64,
        cert_id: ids[index],
        steps: audit(leaves, index),
    }
}

fn valid_node(root: &[u8; 32], leaf_count: u64, node: &ProofNode) -> bool {
    verify_indexed(
        &revocation_leaf(&node.cert_id),
        node.index,
        leaf_count,
        &node.steps,
        root,
    )
}

fn verify_indexed(
    leaf: &[u8; 32],
    index: u64,
    leaf_count: u64,
    steps: &[Step],
    root: &[u8; 32],
) -> bool {
    if leaf_count == 0 || index >= leaf_count {
        return false;
    }
    let mut hash = *leaf;
    let mut cursor = index;
    let mut count = leaf_count;
    let mut step_index = 0usize;
    while count > 1 {
        let Some(step) = steps.get(step_index) else {
            return false;
        };
        step_index += 1;
        let carry = count % 2 == 1 && cursor == count - 1;
        match (carry, step) {
            (true, Step::Carry) => {}
            (
                false,
                Step::Sibling {
                    side,
                    hash: sibling,
                },
            ) => {
                let expect = if cursor % 2 == 0 { 1 } else { 0 };
                if *side != expect {
                    return false;
                }
                hash = if *side == 0 {
                    parent(sibling, &hash)
                } else {
                    parent(&hash, sibling)
                };
            }
            _ => return false,
        }
        cursor /= 2;
        count = count.div_ceil(2);
    }
    step_index == steps.len() && hash == *root
}

fn audit(leaves: &[[u8; 32]], index: usize) -> Vec<Step> {
    let mut steps = Vec::new();
    let mut level = leaves.to_vec();
    let mut cursor = index;
    while level.len() > 1 {
        let carry = level.len() % 2 == 1 && cursor == level.len() - 1;
        if carry {
            steps.push(Step::Carry);
        } else {
            let sibling = level[cursor ^ 1];
            let side = if cursor % 2 == 0 { 1 } else { 0 };
            steps.push(Step::Sibling {
                side,
                hash: sibling,
            });
        }
        level = fold_level(&level);
        cursor /= 2;
    }
    steps
}

fn fold(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return empty_root();
    }
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        level = fold_level(&level);
    }
    level[0]
}

fn fold_level(level: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let mut next = Vec::new();
    let mut index = 0;
    while index < level.len() {
        let left = level[index];
        if index + 1 < level.len() {
            next.push(parent(&left, &level[index + 1]));
        } else {
            next.push(left);
        }
        index += 2;
    }
    next
}

fn parent(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    sha256(&[&[0x01], left, right])
}

fn revocation_leaf(cert_id: &[u8; 32]) -> [u8; 32] {
    sha256(&[&[0x00], cert_id])
}

fn empty_root() -> [u8; 32] {
    sha256(&[&[0x02]])
}

fn encode_proof(proof: &NonInclusion) -> Cbor {
    let mut entries = vec![(0, Cbor::Int(i128::from(proof.leaf_count)))];
    if let Some(pred) = &proof.pred {
        entries.push((1, encode_node(pred)));
    }
    if let Some(succ) = &proof.succ {
        entries.push((2, encode_node(succ)));
    }
    Cbor::Map(entries)
}

fn encode_node(node: &ProofNode) -> Cbor {
    Cbor::Map(vec![
        (0, Cbor::Int(i128::from(node.index))),
        (1, Cbor::Bytes(node.cert_id.to_vec())),
        (2, Cbor::Array(node.steps.iter().map(encode_step).collect())),
    ])
}

fn encode_step(step: &Step) -> Cbor {
    match step {
        Step::Carry => Cbor::Map(vec![(0, Cbor::Int(1))]),
        Step::Sibling { side, hash } => Cbor::Map(vec![
            (0, Cbor::Int(0)),
            (1, Cbor::Int(i128::from(*side))),
            (2, Cbor::Bytes(hash.to_vec())),
        ]),
    }
}

fn decode_proof(value: &Cbor) -> Option<NonInclusion> {
    let map = read_map(value, &[0, 1, 2], &[0])?;
    let leaf_count = as_u64(map.get(&0)?)?;
    let pred = if map.contains_key(&1) {
        Some(decode_node(map.get(&1)?)?)
    } else {
        None
    };
    let succ = if map.contains_key(&2) {
        Some(decode_node(map.get(&2)?)?)
    } else {
        None
    };
    Some(NonInclusion {
        leaf_count,
        pred,
        succ,
    })
}

fn decode_node(value: &Cbor) -> Option<ProofNode> {
    let map = read_map(value, &[0, 1, 2], &[0, 1, 2])?;
    let index = as_u64(map.get(&0)?)?;
    let cert_id = as_bytes(map.get(&1)?, 32)?;
    let steps = decode_steps(map.get(&2)?)?;
    Some(ProofNode {
        index,
        cert_id,
        steps,
    })
}

fn decode_steps(value: &Cbor) -> Option<Vec<Step>> {
    let Cbor::Array(items) = value else {
        return None;
    };
    if items.len() > 64 {
        return None;
    }
    items.iter().map(decode_step).collect()
}

fn decode_step(value: &Cbor) -> Option<Step> {
    let map = read_map(value, &[0, 1, 2], &[0])?;
    let kind = as_u64(map.get(&0)?)?;
    if kind == 1 {
        if map.contains_key(&1) || map.contains_key(&2) {
            return None;
        }
        return Some(Step::Carry);
    }
    if kind != 0 {
        return None;
    }
    let side = as_u64(map.get(&1)?)?;
    let hash = as_bytes(map.get(&2)?, 32)?;
    if side != 0 && side != 1 {
        return None;
    }
    Some(Step::Sibling {
        side: side as u8,
        hash,
    })
}

fn read_map<'a>(
    value: &'a Cbor,
    allowed: &[u64],
    required: &[u64],
) -> Option<std::collections::BTreeMap<u64, &'a Cbor>> {
    let Cbor::Map(entries) = value else {
        return None;
    };
    let mut out = std::collections::BTreeMap::new();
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

fn as_bytes(value: &Cbor, length: usize) -> Option<[u8; 32]> {
    let Cbor::Bytes(bytes) = value else {
        return None;
    };
    if bytes.len() != length || length != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes);
    Some(out)
}
