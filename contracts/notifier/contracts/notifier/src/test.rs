#![cfg(test)]

use super::*;
use soroban_sdk::Env;

#[test]
fn test_notify_increments_count() {
    let env = Env::default();
    let contract_id = env.register(NotifierContract, ());
    let client = NotifierContractClient::new(&env, &contract_id);

    assert_eq!(client.count(), 0);
    client.notify();
    client.notify();
    assert_eq!(client.count(), 2);
}
