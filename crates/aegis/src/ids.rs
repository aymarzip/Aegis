pub fn new(prefix: &str) -> String {
    format!("{}_{}", prefix, ulid::Ulid::new())
}
