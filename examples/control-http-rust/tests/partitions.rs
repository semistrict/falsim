//! The Rust driver tests the two HTTP services declared in compose.yaml.
use falsim_test::{Replay, Result, Suite, sim};
use reqwest::Client;
use serde_json::json;
use tokio::time::{Duration, sleep, timeout};

const PEERS: [&str; 2] = ["east", "west"];

fn cluster() -> Suite {
    Suite::from_path("compose.yaml")
        .max_workers(2)
        .verify_replay(Replay::Every)
}

async fn identity(client: &Client, peer: &str) -> reqwest::Result<String> {
    client
        .get(format!("http://{peer}:8080/identity"))
        .send()
        .await?
        .error_for_status()?
        .text()
        .await
}

// The driver and both services boot together. Only retry during startup.
async fn ready_client() -> Result<Client> {
    let client = Client::builder().timeout(Duration::from_secs(1)).build()?;
    let ready = async |peer: &str| {
        loop {
            match identity(&client, peer).await {
                Err(e) if e.is_connect() => sleep(Duration::from_millis(10)).await,
                response => return response,
            }
        }
    };
    let replies = timeout(Duration::from_secs(5), async {
        tokio::try_join!(ready("east"), ready("west"))
    })
    .await??;
    assert_eq!([replies.0, replies.1], PEERS);
    Ok(client)
}

async fn isolate(peer: &str) -> Result<()> {
    let driver = &sim::meta_async().await?["node"];
    let result = sim::call_async("partition", json!({"a": [driver], "b": [peer]})).await?;
    assert_eq!(result["blocked_links"], 2);
    Ok(())
}

#[falsim_test::test(cluster())]
async fn callback_partitions_are_discarded() -> Result<()> {
    let client = ready_client().await?;
    let isolated = sim::fork_map_async(&PEERS, async |peer| {
        assert_eq!(
            sim::call_async("status", json!({})).await.unwrap()["active_partitions"],
            json!([])
        );
        isolate(peer).await.unwrap();
        peer.to_string()
    })
    .await?;

    assert_eq!(isolated, PEERS);
    assert_eq!(
        sim::call_async("status", json!({})).await?["active_partitions"],
        json!([])
    );
    let (east, west) = tokio::try_join!(identity(&client, "east"), identity(&client, "west"))?;
    assert_eq!([east, west], PEERS);
    sim::report_async(json!({ "isolated": isolated })).await
}

#[falsim_test::test(cluster().cache_key("peers-v1"))]
async fn heal_restores_http() -> Result<()> {
    let client = ready_client().await?;
    let choice = sim::branches_async(&[0, 1]).await?;
    let peer = PEERS[choice.branch];
    let other = PEERS[1 - choice.branch];
    isolate(peer).await?;
    let (blocked, reachable) = tokio::join!(identity(&client, peer), identity(&client, other));
    assert!(blocked.unwrap_err().is_timeout());
    assert_eq!(reachable?, other);

    sim::call_async("heal", json!({})).await?;
    assert_eq!(identity(&client, peer).await?, peer);
    sim::report_async(json!({"recovered": peer})).await
}
