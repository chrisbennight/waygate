//! Tool names as clients see them.
//!
//! Every tool's real name is `<source>.<tool>`, where the source is an
//! upstream server or a built-in namespace. MCP allows `.` in tool names, but
//! several clients and model APIs accept only `^[a-zA-Z0-9_-]{1,64}$` and drop
//! every tool whose name contains a dot. `tools/list` therefore shows each
//! tool under its shown name: the real name with every character outside
//! `[A-Za-z0-9_-]` replaced by `_`. `tools/call` maps a shown name back to the
//! one real name it stands for before anything else sees the request, so
//! catalog identity, authorization, policy, audit, tasks and routing keep
//! using the real name.
//!
//! Server names may contain `_`, so a shown name cannot be split to find its
//! source. It belongs to the one configured source whose shown name it begins
//! with, followed by `_`; a shown name that more than one configured source
//! could begin is refused. That choice depends only on configured names,
//! never on which upstreams are connected or what they currently list, and a
//! configuration change can only make a shown name refused, never move it to
//! another source. Built-in namespaces are reserved against upstream names
//! that could begin their shown names. Within the source, the call reaches
//! the one tool whose shown name matches; two tools of one source with the
//! same shown name are never guessed between. When the source's catalog
//! cannot be read or lists no match, the call goes to that source under the
//! rest of the name, so it gets exactly the answer the dotted call would.
//!
//! A listed tool keeps its dotted name when its shown name could begin with
//! more than one source or when another listed tool of its source shares it,
//! so every shown name listed is one a call accepts. Both decisions use only
//! configured names and the caller's own view, so a listing reveals nothing
//! about tools the caller cannot see and reads no extra catalog state.

use std::collections::{BTreeMap, HashMap};

pub use waygate_core::shown_tool_name as presented_name;

/// Initialize and discover instructions explaining shown names.
pub const GUIDANCE: &str = "Tool names in tools/list use `_` in place of `.` and of any other \
     character outside letters, digits, `_` and `-`, for example `codemode_search`; tools/call \
     accepts either that name or the dotted `<server>.<tool>` name.";

/// Whether `name` is a real dotted name rather than a shown name. Every real
/// name contains a dot and no shown name does.
pub fn is_real_name(name: &str) -> bool {
    name.contains('.')
}

/// The source a shown name belongs to: the one of `sources` whose shown name
/// followed by `_` begins `received`. `None` when no source or more than one
/// distinct source does.
pub fn source_for<'a, I>(received: &str, sources: I) -> Option<&'a str>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut matches = sources.into_iter().filter(|source| {
        received
            .strip_prefix(presented_name(source).as_str())
            .is_some_and(|rest| rest.len() > 1 && rest.starts_with('_'))
    });
    let first = matches.next()?;
    matches.all(|other| other == first).then_some(first)
}

/// The one tool among `tools` whose shown name is `received`, or `None` when
/// no tool or more than one distinct tool has it.
pub fn unique_match<'a, I>(received: &str, tools: I) -> Option<&'a str>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut matches = tools
        .into_iter()
        .filter(|tool| presented_name(tool) == received);
    let first = matches.next()?;
    matches.all(|other| other == first).then_some(first)
}

/// The real name `received` selects: a dotted name as given, or a name in the
/// one source it belongs to. Within the source it is the one tool whose shown
/// name is `received`. When `tools_of` cannot read the source (`None`) or
/// lists no such tool, it is the rest of the name in that source, so the call
/// gets the same answer as that dotted call. `None` when no single source
/// owns the name or two of its tools share it.
pub async fn real_name<'s, F, Fut>(
    received: &str,
    sources: &'s [String],
    tools_of: F,
) -> Option<String>
where
    F: FnOnce(&'s str) -> Fut,
    Fut: std::future::Future<Output = Option<Vec<String>>>,
{
    if is_real_name(received) {
        return Some(received.to_owned());
    }
    let source = source_for(received, sources.iter().map(String::as_str))?;
    let rest = &received[presented_name(source).len() + 1..];
    let tools = tools_of(source).await.unwrap_or_default();
    let mut matches = tools.iter().filter(|tool| presented_name(tool) == rest);
    let tool = match (matches.next(), matches.next()) {
        (Some(tool), None) => tool.as_str(),
        (Some(_), Some(_)) => return None,
        (None, _) => rest,
    };
    Some(format!("{source}.{tool}"))
}

/// Names of every configured source: built-in namespaces and upstream
/// servers.
pub async fn sources(
    builtins: &[crate::builtin::SharedBuiltinTools],
    catalog: &dyn crate::catalog::UpstreamCatalog,
) -> Vec<String> {
    let mut sources: Vec<String> = builtins
        .iter()
        .map(|builtin| builtin.namespace().to_owned())
        .collect();
    sources.extend(catalog.list_servers().await);
    sources
}

/// Real names of every tool the given built-in namespaces serve.
pub fn builtin_real_names<'a, I>(builtins: I) -> Vec<String>
where
    I: IntoIterator<Item = &'a crate::builtin::SharedBuiltinTools>,
{
    builtins
        .into_iter()
        .flat_map(|builtin| {
            let namespace = builtin.namespace().to_owned();
            builtin
                .catalog()
                .tools
                .iter()
                .map(|record| format!("{namespace}.{}", record.identity.name))
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Tool names of one built-in namespace, or `None` when `source` is not one.
pub fn builtin_tools(
    builtins: &[crate::builtin::SharedBuiltinTools],
    source: &str,
) -> Option<Vec<String>> {
    builtins
        .iter()
        .find(|builtin| builtin.namespace() == source)
        .map(|builtin| {
            builtin
                .catalog()
                .tools
                .iter()
                .map(|record| record.identity.name.clone())
                .collect()
        })
}

/// Tool names one source offers a caller's tenant: a built-in namespace's
/// fixed catalog, or every tool the upstream's catalog resolves for the
/// tenant, whatever its current admission, so a call by shown name gets the
/// same answer as one by dotted name. `None` when the catalog cannot be read.
pub async fn source_tools(
    builtins: &[crate::builtin::SharedBuiltinTools],
    catalog: &dyn crate::catalog::UpstreamCatalog,
    tenant: &str,
    source: &str,
) -> Option<Vec<String>> {
    use crate::catalog::ResolvedInvocationTool;
    if let Some(tools) = builtin_tools(builtins, source) {
        return Some(tools);
    }
    match catalog.list_discovery_tools(tenant, source).await {
        Ok(resolved) => Some(
            resolved
                .into_iter()
                .map(|tool| match tool {
                    ResolvedInvocationTool::Ready(snapshot) => snapshot.facts().name.clone(),
                    ResolvedInvocationTool::Refused { tool, .. }
                    | ResolvedInvocationTool::Unavailable { tool, .. } => tool,
                })
                .collect(),
        ),
        Err(error) => {
            tracing::debug!(
                server = %source,
                error = %error.message,
                "shown tool name lookup could not read the upstream catalog"
            );
            None
        }
    }
}

/// Text with every built-in tool name written in its shown form, longest
/// names first so no name is rewritten inside a longer one.
pub fn with_shown_builtin_names(text: &str, builtin_names: &[String]) -> String {
    let mut names: Vec<&String> = builtin_names.iter().collect();
    names.sort_unstable_by_key(|name| std::cmp::Reverse(name.len()));
    let mut text = text.to_owned();
    for name in names {
        text = text.replace(name.as_str(), &presented_name(name));
    }
    text
}

/// Shown names for one listing: the real names a caller can see, decided
/// with the configured sources.
#[derive(Debug, Default)]
pub struct ShownNames {
    shown: HashMap<String, String>,
}

impl ShownNames {
    /// Decide the shown name of every real name in `listed`, logging each
    /// one that keeps its dotted name and why.
    pub fn new<'a, L>(listed: L, sources: &[String]) -> Self
    where
        L: IntoIterator<Item = &'a str>,
    {
        let mut by_shown: BTreeMap<String, Vec<&'a str>> = BTreeMap::new();
        for real in listed {
            if !is_real_name(real) {
                continue;
            }
            let entry = by_shown.entry(presented_name(real)).or_default();
            if !entry.contains(&real) {
                entry.push(real);
            }
        }
        let mut shown = HashMap::new();
        for (name, owners) in by_shown {
            if owners.len() > 1 {
                tracing::warn!(
                    shown_name = %name,
                    tools = ?owners,
                    "tools sharing one shown name are listed under their dotted names only; \
                     rename a tool to give each a distinct name"
                );
                continue;
            }
            let real = owners[0];
            let source = real.split_once('.').map_or(real, |(source, _)| source);
            if source_for(&name, sources.iter().map(String::as_str)) != Some(source) {
                tracing::warn!(
                    shown_name = %name,
                    tool = %real,
                    "tool is listed under its dotted name only because its shown name could \
                     begin with more than one server; rename a server to give it a distinct name"
                );
                continue;
            }
            shown.insert(real.to_owned(), name);
        }
        Self { shown }
    }

    /// The name a client is shown for `real`, or `None` when it keeps its
    /// dotted name.
    pub fn shown(&self, real: &str) -> Option<&str> {
        self.shown.get(real).map(String::as_str)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owned(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    #[test]
    fn presented_names_replace_every_disallowed_character() {
        assert_eq!(presented_name("codemode.search"), "codemode_search");
        assert_eq!(presented_name("gateway-skills.load"), "gateway-skills_load");
        assert_eq!(presented_name("garage.buckets.list"), "garage_buckets_list");
        assert_eq!(presented_name("my server.a/b:c é"), "my_server_a_b_c__");
    }

    #[test]
    fn real_names_are_recognized_by_their_dot() {
        assert!(is_real_name("garage.buckets_list"));
        assert!(!is_real_name("garage_buckets_list"));
    }

    #[test]
    fn a_shown_name_belongs_to_exactly_one_configured_source() {
        let sources = ["home_assistant", "home_assistant_parents", "garage"];
        assert_eq!(source_for("garage_buckets_list", sources), Some("garage"));
        assert_eq!(
            source_for("home_assistant_get_state", sources),
            Some("home_assistant")
        );
        // Both `home_assistant` and `home_assistant_parents` could begin it.
        assert_eq!(
            source_for("home_assistant_parents_get_state", sources),
            None
        );
        assert_eq!(source_for("garagebuckets", sources), None);
        assert_eq!(source_for("garage_", sources), None);
        // Two servers with the same shown name.
        assert_eq!(source_for("a_b_tool", ["a b", "a_b"]), None);
    }

    #[test]
    fn matching_refuses_to_guess_between_distinct_tools() {
        assert_eq!(unique_match("x_y", ["x.y", "x_y"]), None);
        assert_eq!(unique_match("x_y", ["x.y", "z"]), Some("x.y"));
        assert_eq!(unique_match("x_y", ["z"]), None);
    }

    #[tokio::test]
    async fn a_shown_name_maps_only_within_its_own_source() {
        let sources = owned(&["garage", "docs", "docs_archive"]);
        let tools = |source: &str| {
            let tools = match source {
                "garage" => Some(owned(&["buckets.list", "x.y", "x_y"])),
                "docs" => Some(owned(&["archive_delete"])),
                "docs_archive" => Some(owned(&["delete"])),
                _ => None,
            };
            async move { tools }
        };
        assert_eq!(
            real_name("garage_buckets_list", &sources, tools)
                .await
                .as_deref(),
            Some("garage.buckets.list")
        );
        assert_eq!(
            real_name("garage.anything", &sources, tools)
                .await
                .as_deref(),
            Some("garage.anything")
        );
        assert_eq!(real_name("garage_x_y", &sources, tools).await, None);
        // `docs_archive` was added next to `docs`: the name could begin with
        // either, so it is refused rather than moved to the new server.
        assert_eq!(
            real_name("docs_archive_delete", &sources, tools).await,
            None
        );
        // No configured source owns it.
        assert_eq!(real_name("unknown_tool", &sources, tools).await, None);
        // A source that cannot be read, or lists nothing right now, is still
        // the only place the name can go: the call is forwarded there under
        // the rest of the name and gets that dotted call's answer.
        let unreadable = |_: &str| async { None };
        assert_eq!(
            real_name("garage_buckets_list", &sources, unreadable)
                .await
                .as_deref(),
            Some("garage.buckets_list")
        );
        let empty = |_: &str| async { Some(Vec::new()) };
        assert_eq!(
            real_name("garage_ping", &sources, empty).await.as_deref(),
            Some("garage.ping")
        );
    }

    #[test]
    fn listings_keep_dotted_names_that_a_call_could_not_take_back() {
        let sources = owned(&["garage", "home_assistant", "home_assistant_parents"]);
        let names = ShownNames::new(
            [
                "garage.buckets.list",
                "garage.x.y",
                "garage.x_y",
                "home_assistant.parents_ha_get_state",
                "home_assistant_parents.get_state",
                "home_assistant.get_state",
            ],
            &sources,
        );
        assert_eq!(
            names.shown("garage.buckets.list"),
            Some("garage_buckets_list")
        );
        assert_eq!(names.shown("garage.x.y"), None);
        assert_eq!(names.shown("garage.x_y"), None);
        assert_eq!(names.shown("home_assistant.parents_ha_get_state"), None);
        assert_eq!(names.shown("home_assistant_parents.get_state"), None);
        assert_eq!(
            names.shown("home_assistant.get_state"),
            Some("home_assistant_get_state")
        );
        assert_eq!(names.shown("unlisted.tool"), None);
    }

    #[test]
    fn built_in_names_in_text_are_written_in_their_shown_form() {
        let names = owned(&["codemode.search", "codemode.search_all"]);
        assert_eq!(
            with_shown_builtin_names("use codemode.search_all or codemode.search.", &names),
            "use codemode_search_all or codemode_search."
        );
    }

    #[test]
    fn a_withheld_shown_name_is_logged_with_every_tool_that_lost_it() {
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Default)]
        struct Captured(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Captured {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        let sources = owned(&["a", "garage"]);
        tracing::subscriber::with_default(subscriber, || {
            ShownNames::new(["a.x.y", "a.x_y", "garage.list"], &sources);
        });
        let logged = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
        assert_eq!(logged.lines().count(), 1, "{logged}");
        for expected in ["WARN", "a_x_y", "a.x.y", "a.x_y"] {
            assert!(logged.contains(expected), "{expected} missing: {logged}");
        }
        assert!(!logged.contains("garage"), "{logged}");
    }
}
