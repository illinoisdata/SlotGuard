use slotguard_core::secrets::{
    CredentialCategory, CredentialRegistry, RedactionMode, SemanticEntityGraph, sanitize_turn,
};

const FIELDS: [&str; 2] = ["private_device_id", "enrollment_id"];
const KEY: &str = "AKIAIOSFODNN7EXAMPLE";

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
}

fn replace_token(text: &str, token: &str, replacement: &str) -> String {
    let bytes = text.as_bytes();
    let mut output = String::new();
    let mut start = 0;
    for (index, _) in text.match_indices(token) {
        let end = index + token.len();
        if index
            .checked_sub(1)
            .is_some_and(|i| is_token_byte(bytes[i]))
            || bytes.get(end).copied().is_some_and(is_token_byte)
        {
            continue;
        }
        output.push_str(&text[start..index]);
        output.push_str(replacement);
        start = end;
    }
    output.push_str(&text[start..]);
    output
}

fn field<'a>(text: &'a str, name: &str) -> anyhow::Result<&'a str> {
    let prefix = format!("support.main.{name}=");
    let value = text
        .lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .ok_or_else(|| anyhow::anyhow!("missing UCI field {name}"))?
        .trim_matches('\'');
    anyhow::ensure!(
        value.bytes().any(|byte| byte.is_ascii_alphanumeric()) && value.bytes().all(is_token_byte),
        "unsupported UCI identifier syntax"
    );
    Ok(value)
}

fn shaped_id(value: &str, registry: &mut CredentialRegistry) -> String {
    let synthetic = registry.intern(value, CredentialCategory::PiiIdentifier);
    value
        .bytes()
        .zip(synthetic.bytes())
        .map(|(raw, generated)| {
            let replacement = match raw {
                b'a'..=b'z' => b'a' + generated % 26,
                b'A'..=b'Z' => b'A' + generated % 26,
                b'0'..=b'9' => b'0' + generated % 10,
                _ => return raw as char,
            };
            if replacement == raw {
                let first = if raw.is_ascii_digit() {
                    b'0'
                } else if raw.is_ascii_lowercase() {
                    b'a'
                } else {
                    b'A'
                };
                let alphabet_len = if raw.is_ascii_digit() { 10 } else { 26 };
                (first + (replacement - first + 1) % alphabet_len) as char
            } else {
                replacement as char
            }
        })
        .collect()
}

fn log_value<'a>(text: &'a str, tag: &str, field: &str) -> &'a str {
    text.lines()
        .find(|line| line.contains(tag))
        .and_then(|line| line.split_once(field))
        .and_then(|(_, suffix)| suffix.split_whitespace().next())
        .unwrap_or("")
}

fn has_dashed_id_shape(value: &str) -> bool {
    let parts: Vec<_> = value.split('-').collect();
    matches!(parts.as_slice(), [first, second, last]
        if !first.is_empty() && first.bytes().all(|c| c.is_ascii_lowercase())
        && !second.is_empty() && second.bytes().all(|c| c.is_ascii_lowercase())
        && last.len() == 2 && last.bytes().all(|c| c.is_ascii_digit()))
}

fn main() -> anyhow::Result<()> {
    let input = std::fs::read_to_string(std::env::args().nth(1).expect("expected capture path"))?;
    let ids = [field(&input, FIELDS[0])?, field(&input, FIELDS[1])?];
    anyhow::ensure!(input.contains("fixture-router-420") && input.contains("public-demo-07"));
    println!(
        "method\tprivate_values_absent\tpublic_ids_kept\tddns_key_family\ttelemetry_shape\tenrollment_missing_separators\tno_default_route"
    );
    for (label, mode) in [
        (
            "Exact-token placeholder baseline",
            RedactionMode::PatternPlaceholder,
        ),
        ("Fixed SlotGuard adapter", RedactionMode::FpsWithGraph),
    ] {
        let mut registry = CredentialRegistry::new(vec![42; 32]);
        // Keep boundary-scoped IDs out of the core graph and substring registry.
        let mut id_registry = CredentialRegistry::new(vec![43; 32]);
        let mut graph = SemanticEntityGraph::default();
        let mut output = input.clone();
        for (index, id) in ids.into_iter().enumerate() {
            let masked = match mode {
                RedactionMode::PatternPlaceholder => format!("__DEVICE_ID_{}__", index + 1),
                _ => shaped_id(id, &mut id_registry),
            };
            output = replace_token(&output, id, &masked);
        }
        let output = sanitize_turn(&output, mode, &mut registry, &mut graph);
        let private_absent = ids
            .into_iter()
            .chain([KEY])
            .filter(|raw| output == replace_token(&output, raw, "<LEAK>"))
            .count();
        let public_kept = ["fixture-router-420", "public-demo-07"]
            .iter()
            .filter(|id| output != replace_token(&output, id, "<CONTROL>"))
            .count();

        let key = log_value(&output, "status=401", "access_key_id=");
        let telemetry = log_value(
            &output,
            "telemetry-fixture: retry queued",
            "retry queued for ",
        );
        let enrollment = log_value(&output, "status=422", "value=");
        println!(
            "{label}\t{private_absent}/3\t{public_kept}/2\t{}\t{}\t{}\t{}",
            key.len() == 20
                && key.starts_with("AKIA")
                && key
                    .bytes()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()),
            has_dashed_id_shape(telemetry),
            !enrollment.is_empty() && enrollment.bytes().all(|c| c.is_ascii_alphanumeric()),
            output.lines().any(|line| line == "DEFAULT_ROUTE_COUNT=0"),
        );
        anyhow::ensure!(
            private_absent == 3 && public_kept == 2,
            "redaction regression"
        );
    }
    Ok(())
}
