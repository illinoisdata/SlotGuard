use slotguard_core::secrets::{
    CredentialCategory, CredentialRegistry, RedactionMode, SemanticEntityGraph, sanitize_turn,
};

const FIELD: &str = "support.main.private_device_id=";
const FIXTURE_ID: &str = "fixture-router-42";
const EXAMPLE_KEY: &str = "AKIAIOSFODNN7EXAMPLE";
const CLUES: [&str; 5] = [
    "status=401", "status=200", "retry queued", "worker heartbeat late", "OpenWrt",
];
const PUBLIC_CONTROLS: [&str; 2] = ["public-demo-07", "fixture-router-420"];

fn replace_token(text: &str, token: &str) -> String {
    let token_byte = |c: u8| c.is_ascii_alphanumeric() || c == b'-' || c == b'_';
    let bytes = text.as_bytes();
    let mut result = String::new();
    let mut start = 0;
    for (index, _) in text.match_indices(token) {
        let end = index + token.len();
        if index.checked_sub(1).is_some_and(|i| token_byte(bytes[i]))
            || bytes.get(end).copied().is_some_and(token_byte)
        {
            continue;
        }
        result.push_str(&text[start..index]);
        result.push_str("__DEVICE_ID__");
        start = end;
    }
    result.push_str(&text[start..]);
    result
}

fn count_token(text: &str, token: &str) -> usize {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
        .filter(|piece| *piece == token)
        .count()
}

fn main() -> anyhow::Result<()> {
    let path = std::env::args().nth(1).expect("usage: openwrt_extended DIAGNOSTICS");
    let input = std::fs::read_to_string(path)?;
    let config_line = input.lines().find(|line| line.starts_with(FIELD))
        .ok_or_else(|| anyhow::anyhow!("missing UCI field"))?;
    let configured = config_line[FIELD.len()..].trim_matches('\'');
    anyhow::ensure!(configured == FIXTURE_ID, "unrecognized fixture ID");
    anyhow::ensure!(count_token(&input, configured) == 3, "expected three ID exposures");
    anyhow::ensure!(count_token(&input, EXAMPLE_KEY) == 1, "expected one key exposure");
    for marker in CLUES.into_iter().chain(PUBLIC_CONTROLS) {
        anyhow::ensure!(input.contains(marker), "missing ground truth marker: {marker}");
    }

    println!("mode\tkey_remaining\tid_remaining\tclues_kept\tpublic_controls_kept");
    for (label, mode, field_rule) in [
        ("Unredacted", RedactionMode::None, 0),
        ("Pattern placeholder", RedactionMode::PatternPlaceholder, 0),
        ("Pattern placeholder + UCI field", RedactionMode::PatternPlaceholder, 1),
        ("Pattern placeholder + UCI exact-token propagation", RedactionMode::PatternPlaceholder, 2),
        ("Stock SlotGuard FPS + SEG", RedactionMode::FpsWithGraph, 0),
        ("SlotGuard FPS + SEG + UCI field", RedactionMode::FpsWithGraph, 1),
    ] {
        let mut registry = CredentialRegistry::new(vec![42; 32]);
        let mut graph = SemanticEntityGraph::default();
        let rewritten_input = match (mode, field_rule) {
            (RedactionMode::PatternPlaceholder, 2) => replace_token(&input, configured),
            (RedactionMode::PatternPlaceholder, 1) => {
                input.replace(config_line, &format!("{FIELD}'__DEVICE_ID__'"))
            }
            (RedactionMode::FpsWithGraph, 1) => {
                graph.add_node(configured, CredentialCategory::PiiIdentifier);
                input.clone()
            }
            _ => input.clone(),
        };
        let output = sanitize_turn(&rewritten_input, mode, &mut registry, &mut graph);
        println!(
            "{label}\t{}\t{}\t{}/{}\t{}/{}",
            count_token(&output, EXAMPLE_KEY),
            count_token(&output, configured),
            CLUES.iter().filter(|marker| output.contains(**marker)).count(),
            CLUES.len(),
            PUBLIC_CONTROLS.iter().filter(|marker| count_token(&output, marker) > 0).count(),
            PUBLIC_CONTROLS.len(),
        );
    }

    Ok(())
}
