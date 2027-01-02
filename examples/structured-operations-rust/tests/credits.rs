//! A credit copied to a second replica must still count only once on recovery.
use std::collections::{BTreeMap, BTreeSet};

use falsim_test::{Explore, Result, Suite, define_symbols, sdk, sim};
use serde::{Deserialize, Serialize};

define_symbols! {
    mod sym {
        REPLICATED = "replicated",
        LIVE_BALANCE = "live-balance",
        REPLICA_ARRIVES_FIRST = "replica-arrives-first",
        CREDIT_COUNTED_ONCE = "credit-counted-once",
    }
}

#[derive(Serialize, Deserialize)]
enum Op {
    Credit { id: u32, amount: u32 },
    Replicate,
    Read,
}

fn seeds() -> Vec<Vec<Op>> {
    use Op::*;
    vec![
        vec![
            Credit { id: 1, amount: 20 },
            Read,
            Credit { id: 2, amount: 22 },
        ],
        vec![Replicate, Credit { id: 3, amount: 7 }, Read],
    ]
}

type Journal = Vec<(u32, u32)>;

fn recover([first, second]: [Journal; 2]) -> u32 {
    let mut seen = BTreeSet::new();
    first
        .into_iter()
        .chain(second)
        .filter(|(id, _)| seen.insert(*id))
        .map(|(_, amount)| amount)
        .sum()
}

fn broken_recover([first, second]: [Journal; 2]) -> u32 {
    first
        .into_iter()
        .chain(second)
        .map(|(_, amount)| amount)
        .sum()
}

fn check(recovery: fn([Journal; 2]) -> u32) -> Result<()> {
    let mut primary = Journal::new();
    let mut replica = Journal::new();
    // The model knows about client requests, never about replication.
    let mut expected = BTreeMap::new();

    // Setup ends here. Each restored branch receives its own operation list.
    for op in sim::operations(&seeds())? {
        match op {
            Op::Credit { id, amount } => {
                expected.entry(id).or_insert(amount);
                if !primary.iter().any(|&(seen, _)| seen == id) {
                    primary.push((id, amount));
                }
            }
            Op::Replicate => {
                replica.clone_from(&primary);
                sdk::probe_id(sym::REPLICATED);
            }
            Op::Read => {
                let balance: u32 = primary.iter().map(|(_, amount)| amount).sum();
                sdk::always_id!(
                    balance == expected.values().sum::<u32>(),
                    sym::LIVE_BALANCE
                );
            }
        }
        sdk::state_tag(0, replica.len() as u64);
        sdk::state_tag(1, (primary.len() - replica.len()) as u64);
    }

    // Rebuild solely from the two journals, in either arrival order.
    let mut journals = [primary, replica];
    if sdk::buggify_id(sym::REPLICA_ARRIVES_FIRST, None) {
        journals.reverse();
    }
    let balance = recovery(journals);
    sdk::always_id!(
        balance == expected.values().sum::<u32>(),
        sym::CREDIT_COUNTED_ONCE
    );
    Ok(())
}

fn campaign(branches: usize) -> Suite {
    Suite::default()
        .symbols(sym::ALL)
        .seed(42)
        .explore(Explore::new(branches).operations().buggify().minimize(32))
}

#[falsim_test::test(campaign(seeds().len()))]
fn seeds_miss_the_bug() -> Result<()> {
    check(broken_recover)
}

#[falsim_test::test(campaign(64))]
fn recovers_once() -> Result<()> {
    check(recover)
}

#[falsim_test::test(campaign(64))]
#[ignore = "deliberately fails when exploration finds a replicated credit"]
fn double_counts() -> Result<()> {
    check(broken_recover)
}
