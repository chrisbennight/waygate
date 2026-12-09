//! Tool names as clients see them.
//!
//! Every tool's real name is `<source>.<tool>`, where the source is an
//! upstream server or a built-in namespace. MCP allows `.` in tool names, but
//! several clients and model APIs accept only `^[a-zA-Z0-9_-]{1,64}$` and drop
//! every tool whose name contains a dot. `tools/list` therefore shows each
//! tool as `<source>__<tool>`, with every character outside `[A-Za-z0-9_-]`
//! in either part replaced by `_`. `tools/call` maps a shown name back to the
//! one real name it stands for before anything else sees the request, so
//! catalog identity, authorization, policy, audit, tasks and routing keep
//! using the real name.
//!
//! The source is everything before the first `__`. Upstream names may use
//! only letters, digits, `_` and `-`, never contain `__` and never end with
//! `_`, and built-in namespaces follow the same rule, so a shown source part
//! is exactly one source's real name. The split never depends on which
//! upstreams are configured, connected or listing tools, so a shown name can
//! only ever reach the source with exactly that name.
//!
//! Within the source, a tool whose real name already uses only allowed
//! characters is shown under that exact name, and a call by that name goes to
//! exactly that tool. Only a tool with other characters in its name, such as
//! `buckets.list`, needs a lookup: its shown form is matched among the
//! source's tools, and two tools with the same shown form are never guessed
//! between. When the lookup finds nothing, cannot read the catalog, or the
//! source is one the caller may not use, the call goes to the source under the
//! rest of the name, so it gets exactly the answer that dotted call would.
//!
//! A listed tool with other characters keeps its dotted name when another
//! listed tool of its source has its shown form, so every shown name listed is
//! one a call accepts. Those decisions use only the caller's own view, so a
//! listing reveals nothing about tools the caller cannot see and reads no
//! extra catalog state.

use std::collections::{BTreeMap, HashMap};

use async_trait::async_trait;

pub use waygate_core::shown_tool_name as presented_name;

/// What separates the source from the tool in a shown name.
pub const SEPARATOR: &str = "__";

/// Initialize and discover instructions explaining shown names.
pub const GUIDANCE: &str = "Tool names in tools/list are `<server>__<tool>`, with `_` in place of \
     any character outside letters, digits, `_` and `-`, for example `codemode__search`; \
     tools/call accepts either that name or the dotted `<server>.<tool>` name.";

/// Whether `name` is a real dotted name rather than a shown name. Every real
/// name contains a dot and no shown name does.
pub fn is_real_name(name: &str) -> bool {
    name.contains('.')
}

/// The name a client is shown for real name `real`: `<source>__<tool>`.
pub fn shown_name(real: &str) -> String {
    match real.split_once('.') {
        Some((source, tool)) => format!(
            "{}{SEPARATOR}{}",
            presented_name(source),
            presented_name(tool)
        ),
        None => presented_name(real),
    }
}

/// The shown source and shown tool parts of a shown name, split at its first
/// `__`, or `None` when either part is empty.
pub fn split_shown(received: &str) -> Option<(&str, &str)> {
    received
        .split_once(SEPARATOR)
        .filter(|(source, tool)| !source.is_empty() && !tool.is_empty())
}

/// The one of `sources` whose shown form is `shown_source`, or `None` when no
/// source or more than one distinct source has it.
pub fn source_for<'a, I>(shown_source: &str, sources: I) -> Option<&'a str>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut matches = sources
        .into_iter()
        .filter(|source| presented_name(source) == shown_source);
    let first = matches.next()?;
    matches.all(|other| other == first).then_some(first)
}

/// The one tool among `tools` whose shown form is `shown_tool`, or `None`
/// when no tool or more than one distinct tool has it.
pub fn unique_match<'a, I>(shown_tool: &str, tools: I) -> Option<&'a str>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut matches = tools
        .into_iter()
        .filter(|tool| presented_name(tool) == shown_tool);
    let first = matches.next()?;
    matches.all(|other| other == first).then_some(first)
}

/// Whether `name` already uses only the characters clients accept, so it is
/// shown unchanged.
pub fn is_clean(name: &str) -> bool {
    presented_name(name) == name
}

/// What resolving a shown name needs to know about the configured sources.
#[async_trait]
pub trait ToolLookup: Sync {
    /// Whether the caller may use `source` at all. A source the caller may
    /// not use is never read.
    async fn usable(&self, source: &str) -> bool;
    /// Whether `source` has a tool named exactly `tool`, in any state.
    async fn exists(&self, source: &str, tool: &str) -> bool;
    /// Every tool name `source` offers the caller's tenant, or `None` when
    /// they cannot be read.
    async fn tools(&self, source: &str) -> Option<Vec<String>>;
}

/// The real name `received` selects: a dotted name as given, or a name in the
/// one source its shown source part names. Within the source it is the tool
/// named exactly the rest of the name when one exists; otherwise the one tool
/// with other characters whose shown form is the rest. When neither is found,
/// the catalog cannot be read, or the caller may not use the source, it is the
/// rest of the name in that source, so the call gets that dotted call's
/// answer. `None` when no source has the shown source part or two tools share
/// the rest.
pub async fn real_name(
    received: &str,
    sources: &[String],
    lookup: &dyn ToolLookup,
) -> Option<String> {
    if is_real_name(received) {
        return Some(received.to_owned());
    }
    let (shown_source, rest) = split_shown(received)?;
    let source = source_for(shown_source, sources.iter().map(String::as_str))?;
    let forward = Some(format!("{source}.{rest}"));
    if !lookup.usable(source).await || lookup.exists(source, rest).await {
        return forward;
    }
    let tools = lookup.tools(source).await.unwrap_or_default();
    // A catalog may repeat one tool's row; only distinct names can clash.
    let mut matches = tools
        .iter()
        .filter(|tool| !is_clean(tool) && presented_name(tool) == rest)
        .map(String::as_str)
        .collect::<Vec<_>>();
    matches.sort_unstable();
    matches.dedup();
    match matches.as_slice() {
        [tool] => Some(format!("{source}.{tool}")),
        [] => forward,
        _ => None,
    }
}

/// The lookup the gateway uses: built-in catalogs, the upstream catalog for
/// the caller's tenant, and the caller's server-level profile and discovery
/// decisions.
pub struct CatalogLookup<'a> {
    pub builtins: &'a [crate::builtin::SharedBuiltinTools],
    pub catalog: &'a dyn crate::catalog::UpstreamCatalog,
    pub authz: &'a dyn crate::authz::AuthzGate,
    pub principal: Option<&'a waygate_oidc::Principal>,
}

impl CatalogLookup<'_> {
    fn tenant(&self) -> &str {
        self.principal
            .map(|principal| principal.tenant.as_str())
            .unwrap_or(waygate_core::TenantId::DEFAULT)
    }
}

#[async_trait]
impl ToolLookup for CatalogLookup<'_> {
    async fn usable(&self, source: &str) -> bool {
        if builtin_tools(self.builtins, source).is_some() {
            return true;
        }
        match self.principal {
            Some(principal) => {
                !crate::authz::profile_blocks_server(principal, source)
                    && self.authz.may_discover_server(principal, source).await
            }
            None => true,
        }
    }

    async fn exists(&self, source: &str, tool: &str) -> bool {
        use crate::catalog::{ResolvedInvocationTool, ToolRefusal};
        if let Some(tools) = builtin_tools(self.builtins, source) {
            return tools.iter().any(|name| name == tool);
        }
        !matches!(
            self.catalog
                .resolve_invocation_tool(self.tenant(), source, tool)
                .await,
            ResolvedInvocationTool::Refused {
                reason: ToolRefusal::NotInCatalog,
                ..
            }
        )
    }

    async fn tools(&self, source: &str) -> Option<Vec<String>> {
        source_tools(self.builtins, self.catalog, self.tenant(), source).await
    }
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
        text = text.replace(name.as_str(), &shown_name(name));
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
    /// one that keeps its dotted name and why. A tool whose name already uses
    /// only allowed characters is always shown under it; a tool with other
    /// characters is shown only when no other listed tool of its source has
    /// the same shown form.
    pub fn new<'a, L>(listed: L, sources: &[String]) -> Self
    where
        L: IntoIterator<Item = &'a str>,
    {
        let mut by_shown: BTreeMap<String, Vec<&'a str>> = BTreeMap::new();
        for real in listed {
            if !is_real_name(real) {
                continue;
            }
            let entry = by_shown.entry(shown_name(real)).or_default();
            if !entry.contains(&real) {
                entry.push(real);
            }
        }
        let mut shown = HashMap::new();
        for (name, owners) in by_shown {
            let exact: Vec<&str> = owners
                .iter()
                .copied()
                .filter(|real| real.split_once('.').is_some_and(|(_, tool)| is_clean(tool)))
                .collect();
            let owner = match (exact.as_slice(), owners.as_slice()) {
                ([exact], _) => *exact,
                ([], [only]) => *only,
                _ => {
                    tracing::warn!(
                        shown_name = %name,
                        tools = ?owners,
                        "tools sharing one shown name are listed under their dotted names only; \
                         rename a tool to give each a distinct name"
                    );
                    continue;
                }
            };
            for other in owners.iter().filter(|real| **real != owner) {
                tracing::warn!(
                    shown_name = %name,
                    tool = %other,
                    owner = %owner,
                    "tool is listed under its dotted name only because another tool is named \
                     exactly as its shown name"
                );
            }
            let source = owner.split_once('.').map_or(owner, |(source, _)| source);
            let shown_source = split_shown(&name).map_or("", |(source, _)| source);
            if source_for(shown_source, sources.iter().map(String::as_str)) != Some(source) {
                tracing::warn!(
                    shown_name = %name,
                    tool = %owner,
                    "tool is listed under its dotted name only because its server name is not \
                     one clients can be shown"
                );
                continue;
            }
            shown.insert(owner.to_owned(), name);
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
    fn shown_names_separate_source_and_tool_with_a_double_underscore() {
        assert_eq!(shown_name("codemode.search"), "codemode__search");
        assert_eq!(shown_name("gateway-skills.load"), "gateway-skills__load");
        assert_eq!(shown_name("garage.buckets.list"), "garage__buckets_list");
        assert_eq!(
            shown_name("home_assistant.get_state"),
            "home_assistant__get_state"
        );
        assert_eq!(shown_name("my server.a/b:c é"), "my_server__a_b_c__");
        assert_eq!(presented_name("a.b c"), "a_b_c");
    }

    #[test]
    fn real_names_are_recognized_by_their_dot() {
        assert!(is_real_name("garage.buckets_list"));
        assert!(!is_real_name("garage__buckets_list"));
    }

    #[test]
    fn the_source_is_everything_before_the_first_double_underscore() {
        assert_eq!(
            split_shown("home_assistant_parents__get_state"),
            Some(("home_assistant_parents", "get_state"))
        );
        assert_eq!(split_shown("garage__a__b"), Some(("garage", "a__b")));
        assert_eq!(
            split_shown("garage___private"),
            Some(("garage", "_private"))
        );
        assert_eq!(split_shown("garage_buckets"), None);
        assert_eq!(split_shown("__tool"), None);
        assert_eq!(split_shown("garage__"), None);
    }

    #[test]
    fn sources_with_the_same_shown_form_are_never_guessed_between() {
        let sources = ["home_assistant", "home_assistant_parents", "garage"];
        assert_eq!(
            source_for("home_assistant_parents", sources),
            Some("home_assistant_parents")
        );
        assert_eq!(
            source_for("home_assistant", sources),
            Some("home_assistant")
        );
        assert_eq!(source_for("home", sources), None);
        assert_eq!(source_for("a_b", ["a b", "a_b"]), None);
        assert_eq!(source_for("a_b", ["a b"]), Some("a b"));
    }

    #[test]
    fn matching_refuses_to_guess_between_distinct_tools() {
        assert_eq!(unique_match("x_y", ["x.y", "x_y"]), None);
        assert_eq!(unique_match("x_y", ["x.y", "z"]), Some("x.y"));
        assert_eq!(unique_match("x_y", ["z"]), None);
    }

    /// A fixed set of sources and their tools; `None` tools mean the
    /// catalog cannot be read, and `blocked` sources may not be used.
    struct Fixture {
        tools: Vec<(&'static str, Option<Vec<String>>)>,
        blocked: Vec<&'static str>,
    }

    #[async_trait]
    impl ToolLookup for Fixture {
        async fn usable(&self, source: &str) -> bool {
            !self.blocked.contains(&source)
        }
        async fn exists(&self, source: &str, tool: &str) -> bool {
            self.tools(source)
                .await
                .is_some_and(|tools| tools.iter().any(|name| name == tool))
        }
        async fn tools(&self, source: &str) -> Option<Vec<String>> {
            self.tools
                .iter()
                .find(|(name, _)| *name == source)
                .and_then(|(_, tools)| tools.clone())
        }
    }

    fn fixture() -> Fixture {
        Fixture {
            tools: vec![
                (
                    "garage",
                    Some(owned(&[
                        "buckets.list",
                        "buckets.list",
                        "x.y",
                        "x_y",
                        "a.b",
                        "a:b",
                    ])),
                ),
                ("docs", Some(owned(&["archive_delete"]))),
                ("docs_archive", Some(owned(&["delete"]))),
                ("down", None),
                ("empty", Some(Vec::new())),
                ("private", Some(owned(&["secret.op"]))),
            ],
            blocked: vec!["private"],
        }
    }

    #[tokio::test]
    async fn a_shown_name_maps_only_within_the_source_it_names() {
        let sources = owned(&["garage", "docs", "docs_archive", "down", "empty", "private"]);
        let lookup = fixture();
        let real = |name: &'static str| {
            let sources = sources.clone();
            let lookup = &lookup;
            async move { real_name(name, &sources, lookup).await }
        };
        assert_eq!(
            real("garage__buckets_list").await.as_deref(),
            Some("garage.buckets.list")
        );
        assert_eq!(
            real("garage.anything").await.as_deref(),
            Some("garage.anything")
        );
        // A tool named exactly the rest of the name wins over one whose
        // shown form only matches it.
        assert_eq!(real("garage__x_y").await.as_deref(), Some("garage.x_y"));
        // Two tools with other characters share `a_b`: never guessed.
        assert_eq!(real("garage__a_b").await, None);
        // `docs` and `docs_archive` are told apart by the separator, so
        // adding or removing one never moves the other's names.
        assert_eq!(
            real("docs__archive_delete").await.as_deref(),
            Some("docs.archive_delete")
        );
        assert_eq!(
            real("docs_archive__delete").await.as_deref(),
            Some("docs_archive.delete")
        );
        let without_docs = owned(&["garage", "docs_archive"]);
        assert_eq!(
            real_name("docs__archive_delete", &without_docs, &lookup).await,
            None
        );
        // No configured source, or no separator.
        assert_eq!(real("unknown__tool").await, None);
        assert_eq!(real("garage_buckets_list").await, None);
        // A source that cannot be read, lists nothing right now, or may not
        // be used is still the only place the name can go: the call is
        // forwarded there under the rest of the name and gets that dotted
        // call's answer, without reading a catalog the caller may not use.
        assert_eq!(
            real("down__buckets_list").await.as_deref(),
            Some("down.buckets_list")
        );
        assert_eq!(real("empty__ping").await.as_deref(), Some("empty.ping"));
        assert_eq!(
            real("private__secret_op").await.as_deref(),
            Some("private.secret_op")
        );
    }

    #[test]
    fn listings_keep_dotted_names_that_a_call_could_not_take_back() {
        let sources = owned(&[
            "garage",
            "home_assistant",
            "home_assistant_parents",
            "a b",
            "a_b",
        ]);
        let names = ShownNames::new(
            [
                "garage.buckets.list",
                "garage.x.y",
                "garage.x_y",
                "garage.a.b",
                "garage.a:b",
                "home_assistant.parents_get_state",
                "home_assistant_parents.get_state",
                "a b.tool",
            ],
            &sources,
        );
        assert_eq!(
            names.shown("garage.buckets.list"),
            Some("garage__buckets_list")
        );
        // The exactly named tool keeps the shown name; the other is dotted.
        assert_eq!(names.shown("garage.x_y"), Some("garage__x_y"));
        assert_eq!(names.shown("garage.x.y"), None);
        assert_eq!(names.shown("garage.a.b"), None);
        assert_eq!(names.shown("garage.a:b"), None);
        assert_eq!(
            names.shown("home_assistant.parents_get_state"),
            Some("home_assistant__parents_get_state")
        );
        assert_eq!(
            names.shown("home_assistant_parents.get_state"),
            Some("home_assistant_parents__get_state")
        );
        assert_eq!(names.shown("a b.tool"), None);
        assert_eq!(names.shown("unlisted.tool"), None);
    }

    #[test]
    fn built_in_names_in_text_are_written_in_their_shown_form() {
        let names = owned(&["codemode.search", "codemode.search_all"]);
        assert_eq!(
            with_shown_builtin_names("use codemode.search_all or codemode.search.", &names),
            "use codemode__search_all or codemode__search."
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
            ShownNames::new(["a.x.y", "a.x:y", "garage.list"], &sources);
        });
        let logged = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
        assert_eq!(logged.lines().count(), 1, "{logged}");
        for expected in ["WARN", "a__x_y", "a.x.y", "a.x:y"] {
            assert!(logged.contains(expected), "{expected} missing: {logged}");
        }
        assert!(!logged.contains("garage"), "{logged}");
    }
}
