#![cfg(test)]

use super::*;
use soroban_sdk::{testutils::Address as _, Address, Env};

#[contract]
pub struct StubNotifier;

#[contractimpl]
impl StubNotifier {
    pub fn notify(env: Env) {
        let count: u32 = env.storage().instance().get(&symbol_short!("COUNT")).unwrap_or(0);
        env.storage().instance().set(&symbol_short!("COUNT"), &(count + 1));
    }
}

fn setup() -> (
    Env,
    Address,
    Address,
    Address,
    Address,
    EscrowContractClient<'static>,
) {
    let env = Env::default();
    env.mock_all_auths();
    let notifier_id = env.register(StubNotifier, ());
    let contract_id = env.register(EscrowContract, ());
    let client = EscrowContractClient::new(&env, &contract_id);
    let buyer = Address::generate(&env);
    let seller = Address::generate(&env);
    let arbiter = Address::generate(&env);
    client.initialize(&buyer, &seller, &arbiter, &notifier_id, &1000, &50, &9999999999);
    (env, buyer, seller, arbiter, notifier_id, client)
}

#[test]
fn test_release_without_auth_succeeds() {
    // THE flaw: release() has no require_auth, so anyone can release funds.
    let (_env, _buyer, _seller, _arbiter, _notifier, client) = setup();
    client.deposit();
    client.release();
    let state = client.get_state();
    assert!(state.released);
}

#[test]
fn test_resolve_without_auth_succeeds() {
    // THE flaw: resolve() has no arbiter require_auth.
    let (_env, _buyer, _seller, _arbiter, _notifier, client) = setup();
    client.dispute();
    client.resolve(&true);
    let state = client.get_state();
    assert!(state.released);
    assert!(!state.disputed);
}

#[test]
fn test_set_arbiter_without_auth_succeeds() {
    // THE flaw: set_arbiter() has no authorization.
    let (env, _buyer, _seller, _arbiter, _notifier, client) = setup();
    let attacker = Address::generate(&env);
    client.set_arbiter(&attacker);
    let state = client.get_state();
    assert_eq!(state.arbiter, attacker);
}

#[test]
fn test_reinitialize_overwrites_state() {
    // THE flaw: initialize() has no already-initialized guard.
    let (env, _buyer, _seller, _arbiter, notifier, client) = setup();
    let new_buyer = Address::generate(&env);
    let new_seller = Address::generate(&env);
    let new_arbiter = Address::generate(&env);
    client.initialize(&new_buyer, &new_seller, &new_arbiter, &notifier, &1, &0, &0);
    let state = client.get_state();
    assert_eq!(state.buyer, new_buyer);
    assert_eq!(state.amount, 1);
}

#[test]
fn test_get_balance() {
    let (_env, _buyer, _seller, _arbiter, _notifier, client) = setup();
    assert_eq!(client.get_balance(), 1050);
}
