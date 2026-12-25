// The Rust SDK's calls, for checks.sdk-languages.
fn main() {
    falsim_sdk::test_begin("rust demo");
    falsim_sdk::always!(true, "rust-holds");
    for _ in 0..2 {
        falsim_sdk::always!(false, "rust-fails", "{} said so", "rust");
    }
    falsim_sdk::sometimes!(false, "rust-sometimes");
    falsim_sdk::unreachable!("rust-unreachable", "reached");
    falsim_sdk::test_end("rust demo", falsim_sdk::TestResult::Fail);
}
