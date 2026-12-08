//! Tool names as clients see them.
//!
//! Every tool's real name is `<server>.<tool>`. MCP allows `.` in tool
//! names, but several clients and model APIs accept only
//! `^[a-zA-Z0-9_-]{1,64}$` and drop every tool whose name contains a dot.
//! `tools/list` therefore shows each tool under its shown name: the real
//! name with every character outside `[A-Za-z0-9_-]` replaced by `_`.
//! `tools/call` maps a shown name back to the one real name it stands for
//! before anything else sees the request. Catalog identity, authorization,
//! policy, audit, tasks and routing keep using the real name.
//!
//! A shown name cannot be split to find its server, because server names
//! may contain `_`. It is matched against every real name instead. Two real
//! names can share a shown name (server `a_b` with tool `c`, and server `a`
//! with tool `b_c`); such a shown name is never listed or accepted, and both
//! tools remain callable by their real names.

use std::collections::{BTreeMap, BTreeSet};

/// Initialize and discover instructions explaining shown names.
pub const GUIDANCE: &str = "Tool names in tools/list use `_` in place of `.` and of any other \
     character outside letters, digits, `_` and `-`, for example `codemode_search`; tools/call \
     accepts either that name or the dotted `<server>.<tool>` name.";

/// The name a client sees for a real tool name.
pub fn presented_name(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Whether `name` is a real dotted name rather than a shown name. Every real
/// name contains a dot and no shown name does.
pub fn is_real_name(name: &str) -> bool {
    name.contains('.')
}

/// Whether a real name's server part could produce `received`, so lookups
/// build only the catalogs whose tools could match.
pub fn source_could_match(source: &str, received: &str) -> bool {
    received
        .strip_prefix(presented_name(source).as_str())
        .is_some_and(|rest| rest.starts_with('_'))
}

/// The one real name among `names` that presents as `received`, or `None`
/// when no name or more than one distinct name does.
pub fn unique_match<'a, I>(received: &str, names: I) -> Option<&'a str>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut matches = names
        .into_iter()
        .filter(|name| presented_name(name) == received);
    let first = matches.next()?;
    matches.all(|other| other == first).then_some(first)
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

/// Real names of every tool, built-in and upstream, whose server could
/// produce `received` when one is given, or of every tool otherwise.
/// Building a catalog projects every schema, so a lookup reads only the
/// catalogs whose tools could match. `None` means an upstream that could
/// match did not answer: without its names a shared shown name could be taken
/// for another tool's, so the lookup refuses rather than guesses. A listing
/// (`received` is `None`) shows only tools the catalog can read, so an
/// unreadable upstream contributes no names to it.
pub async fn real_names(
    builtins: &[crate::builtin::SharedBuiltinTools],
    catalog: &dyn crate::catalog::UpstreamCatalog,
    received: Option<&str>,
) -> Option<Vec<String>> {
    let mut names = builtin_real_names(builtins.iter().filter(|builtin| {
        received.is_none_or(|received| source_could_match(builtin.namespace(), received))
    }));
    for server in catalog.list_servers().await {
        if received.is_some_and(|received| !source_could_match(&server, received)) {
            continue;
        }
        match catalog.list_tools(&server).await {
            Ok(tools) => names.extend(tools.iter().map(|tool| format!("{server}.{}", tool.name))),
            Err(error) if received.is_some() => {
                tracing::debug!(
                    %server,
                    error = %error.message,
                    "shown tool name lookup could not read an upstream catalog"
                );
                return None;
            }
            Err(_) => {}
        }
    }
    Some(names)
}

/// The real name of the one tool, built-in or upstream, whose shown name is
/// `received`, or `None` when no tool or more than one tool has that name.
pub async fn real_name(
    builtins: &[crate::builtin::SharedBuiltinTools],
    catalog: &dyn crate::catalog::UpstreamCatalog,
    received: &str,
) -> Option<String> {
    let names = real_names(builtins, catalog, Some(received)).await?;
    unique_match(received, names.iter().map(String::as_str)).map(str::to_owned)
}

/// Shown names for a set of real names, with shared shown names withheld.
#[derive(Debug, Default)]
pub struct ShownNames {
    by_shown: BTreeMap<String, BTreeSet<String>>,
}

impl ShownNames {
    pub fn new<I, S>(real_names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut by_shown: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for real in real_names {
            let real = real.into();
            by_shown
                .entry(presented_name(&real))
                .or_default()
                .insert(real);
        }
        Self { by_shown }
    }

    /// The name a client is shown for `real`, or `None` when another real
    /// name shares it or `real` is not in the set.
    pub fn shown(&self, real: &str) -> Option<String> {
        let shown = presented_name(real);
        let owners = self.by_shown.get(&shown)?;
        (owners.len() == 1 && owners.contains(real)).then_some(shown)
    }

    /// Every shown name that more than one real name produces, with those
    /// real names.
    pub fn shared(&self) -> impl Iterator<Item = (&str, &BTreeSet<String>)> {
        self.by_shown
            .iter()
            .filter(|(_, owners)| owners.len() > 1)
            .map(|(shown, owners)| (shown.as_str(), owners))
    }
}

/// Log every shown name withheld because several real names share it, so an
/// operator can find which tools lost their shown name and why.
pub fn warn_shared(names: &ShownNames) {
    for (shown, owners) in names.shared() {
        tracing::warn!(
            shown_name = %shown,
            tools = ?owners,
            "tools sharing one shown name are listed under their dotted names only; rename an \
             upstream or tool to give each a distinct name"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn source_matching_needs_a_separator_after_the_server() {
        assert!(source_could_match(
            "home_assistant",
            "home_assistant_get_state"
        ));
        assert!(source_could_match("my server", "my_server_x"));
        assert!(!source_could_match("home", "homeassistant_get_state"));
        assert!(!source_could_match("home", "home"));
    }

    #[test]
    fn matching_uses_real_names_rather_than_splitting() {
        let names = [
            "codemode.search",
            "gateway-skills.load",
            "gateway-skills.read_file",
        ];
        assert_eq!(
            unique_match("codemode_search", names),
            Some("codemode.search")
        );
        assert_eq!(
            unique_match("gateway-skills_read_file", names),
            Some("gateway-skills.read_file")
        );
        assert_eq!(unique_match("codemode_missing", names), None);
    }

    #[test]
    fn matching_refuses_to_guess_between_distinct_names() {
        assert_eq!(unique_match("a_b_c", ["a.b_c", "a_b.c"]), None);
        assert_eq!(unique_match("a_b", ["a.b", "a.b"]), Some("a.b"));
    }

    #[test]
    fn shared_shown_names_are_withheld_from_every_owner() {
        let names = ShownNames::new(["a.b_c", "a_b.c", "garage.buckets.list"]);
        assert_eq!(names.shown("a.b_c"), None);
        assert_eq!(names.shown("a_b.c"), None);
        assert_eq!(
            names.shown("garage.buckets.list").as_deref(),
            Some("garage_buckets_list")
        );
        assert_eq!(names.shown("unknown.tool"), None);
        let shared: Vec<_> = names.shared().map(|(shown, _)| shown).collect();
        assert_eq!(shared, ["a_b_c"]);
    }

    #[test]
    fn a_shared_shown_name_is_logged_with_every_tool_that_lost_it() {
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
        tracing::subscriber::with_default(subscriber, || {
            warn_shared(&ShownNames::new(["a.b_c", "a_b.c", "garage.list"]));
        });
        let logged = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
        assert_eq!(logged.lines().count(), 1, "{logged}");
        for expected in ["WARN", "a_b_c", "a.b_c", "a_b.c"] {
            assert!(logged.contains(expected), "{expected} missing: {logged}");
        }
        assert!(!logged.contains("garage"), "{logged}");
    }
}
