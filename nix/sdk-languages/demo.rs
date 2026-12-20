// The Rust SDK's calls, for checks.sdk-languages.
fn main() {
    falsum_sdk::test_begin("rust demo");
    falsum_sdk::always!(true, "rust-holds");
    for _ in 0..2 {
        falsum_sdk::always!(false, "rust-fails", "{} said so", "rust");
    }
    falsum_sdk::sometimes!(false, "rust-sometimes");
    falsum_sdk::unreachable!("rust-unreachable", "reached");
    falsum_sdk::test_end("rust demo", falsum_sdk::TestResult::Fail);
}
