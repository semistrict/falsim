// The Rust SDK's calls, for checks.sdk-languages.
fn main() {
    let status = falsim_sdk::guest_test("rust demo", || {
        falsim_sdk::always!(true, "rust-holds");
        for _ in 0..2 {
            falsim_sdk::always!(false, "rust-fails", "{} said so", "rust");
        }
        falsim_sdk::sometimes!(false, "rust-sometimes");
        falsim_sdk::unreachable!("rust-unreachable", "reached");
        std::process::ExitCode::FAILURE
    });
    assert_eq!(status, std::process::ExitCode::FAILURE);
}
