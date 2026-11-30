use mergeseal::{
    delegate_token, issue_token, release_chain, release_single, verify_action_proof, verify_token,
    BenchKeys,
};

#[test]
fn release_tokens_verify() {
    let keys = BenchKeys::generate();
    let issued = issue_token(&keys, 4);
    let delegated = delegate_token(&keys, 8);
    let single = release_single(&keys);
    let chain = release_chain(&keys);
    assert_eq!(verify_token(&issued, &single.opts).state, "fresh");
    assert_eq!(verify_token(&delegated, &single.opts).state, "fresh");
    assert_eq!(verify_token(&single.token, &single.opts).state, "fresh");
    assert!(verify_action_proof(&single.proof, &single.public_key, &single.cert_id).ok);
    let chain_result = verify_token(&chain.token, &chain.opts);
    assert_eq!(chain_result.state, "fresh");
    assert_eq!(chain_result.meet.expect("meet").hops, 4);
    assert!(verify_action_proof(&chain.proof, &chain.public_key, &chain.cert_id).ok);
}
