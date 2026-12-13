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
    // The plain client unwraps Result: initialize returns () and panics on Err.
    client.initialize(&buyer, &seller, &arbiter, &notifier_id, &1000, &50, &9999999999);
    (env, buyer, seller, arbiter, notifier_id, client)
}

#[test]
fn test_release_succeeds_with_buyer_auth() {
    let (_env, _buyer, _seller, _arbiter, _notifier, client) = setup();
    client.deposit();
    client.release();
    let state = client.get_state();
    assert!(state.released);
}

#[test]
#[should_panic]
fn test_release_without_auth_fails() {
    // No mock auths: require_auth must fail (plain client panics on Err).
    let env = Env::default();
    let notifier_id = env.register(StubNotifier, ());
    let contract_id = env.register(EscrowContract, ());
    let client = EscrowContractClient::new(&env, &contract_id);
    let buyer = Address::generate(&env);
    let seller = Address::generate(&env);
    let arbiter = Address::generate(&env);
    client.initialize(&buyer, &seller, &arbiter, &notifier_id, &1000, &50, &9999999999);
    client.release();
}

#[test]
fn test_double_release_rejected() {
    let (_env, _buyer, _seller, _arbiter, _notifier, client) = setup();
    client.deposit();
    client.release();
    // try_ captures the contract error instead of panicking.
    assert_eq!(client.try_release(), Err(Ok(Error::AlreadySettled)));
}

#[test]
fn test_reinitialize_rejected() {
    let (env, _buyer, _seller, _arbiter, notifier, client) = setup();
    let new_buyer = Address::generate(&env);
    let new_seller = Address::generate(&env);
    let new_arbiter = Address::generate(&env);
    assert_eq!(
        client.try_initialize(&new_buyer, &new_seller, &new_arbiter, &notifier, &1, &0, &0),
        Err(Ok(Error::AlreadyInitialized))
    );
}

#[test]
fn test_resolve_requires_dispute() {
    let (_env, _buyer, _seller, _arbiter, _notifier, client) = setup();
    assert_eq!(client.try_resolve(&true), Err(Ok(Error::NotDisputed)));
}

#[test]
fn test_get_balance() {
    let (_env, _buyer, _seller, _arbiter, _notifier, client) = setup();
    assert_eq!(client.get_balance(), 1050);
}
