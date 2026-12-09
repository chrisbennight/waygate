//! HTTP-level glue: metadata discovery + rmcp client construction.

pub mod discover;
pub mod rpc;

/// The name the gateway's `tools/list` shows for a dotted tool name: every
/// `.` written as `__`. `None` when that would not read back exactly (other
/// characters, `__`, or `_` next to `.`), in which case the tool is listed
/// under its dotted name.
pub fn shown_tool_name(name: &str) -> Option<String> {
    let allowed = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.');
    let reversible = name
        .split_once('.')
        .is_some_and(|(server, tool)| !server.is_empty() && !tool.is_empty())
        && name.chars().all(allowed)
        && !name.contains("__")
        && !name.contains("_.")
        && !name.contains("._");
    reversible.then(|| name.replace('.', "__"))
}
