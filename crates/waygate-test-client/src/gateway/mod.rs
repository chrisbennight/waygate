//! HTTP-level glue: metadata discovery + rmcp client construction.

pub mod discover;
pub mod rpc;

/// The name the gateway's `tools/list` shows for a dotted tool name:
/// `<server>__<tool>`, with every character outside `[A-Za-z0-9_-]` in
/// either part replaced by `_`. A tool whose shown name is not available is
/// listed under its dotted name instead.
pub fn shown_tool_name(name: &str) -> String {
    let part = |text: &str| -> String {
        text.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    };
    match name.split_once('.') {
        Some((server, tool)) => format!("{}__{}", part(server), part(tool)),
        None => part(name),
    }
}
