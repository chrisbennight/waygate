//! Tool names as clients see them.
//!
//! Every tool's real name is `<source>.<tool>`, where the source is an
//! upstream server or a built-in namespace. MCP allows `.` in tool names, but
//! several clients and model APIs accept only `^[a-zA-Z0-9_-]{1,64}$` and drop
//! every tool whose name contains a dot. `tools/list` therefore shows each
//! tool under its real name with every `.` written as `__`, so
//! `garage.buckets.list` is shown as `garage__buckets__list`. `tools/call`
//! turns a shown name back into the real name before anything else sees the
//! request, so catalog identity, authorization, policy, audit, tasks and
//! routing keep using the real name.
//!
//! The mapping is exact in both directions and needs no catalog, so a shown
//! name always means one real name, whatever upstreams are configured,
//! connected or listing. A name is shown this way only when it reads back
//! unchanged: it uses only letters, digits, `_`, `-` and `.`, contains no
//! `__`, has no `_` next to a `.`, and has a source and a tool on either
//! side of its first `.`. Any other tool, including every tool of a server
//! whose own name breaks the rule, is listed under its dotted name. Reading back turns the first `__`
//! into the first `.`, which is where dispatch splits the source from the
//! tool.

/// What a `.` is written as in a shown name.
pub const DOT: &str = "__";

/// Initialize and discover instructions explaining shown names.
pub const GUIDANCE: &str = "Tool names in tools/list write each `.` of the dotted \
     `<server>.<tool>` name as `__`, for example `codemode__search`; tools/call accepts either \
     form.";

/// Whether `name` is a real dotted name rather than a shown name. Every real
/// name contains a dot and no shown name does.
pub fn is_real_name(name: &str) -> bool {
    name.contains('.')
}

/// The name a client is shown for real name `real`: every `.` written as
/// `__`. `None` when the result would not read back as `real`, in which case
/// the tool is listed under its dotted name.
pub fn shown_name(real: &str) -> Option<String> {
    let allowed = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.');
    let reversible = real
        .split_once('.')
        .is_some_and(|(source, tool)| !source.is_empty() && !tool.is_empty())
        && real.chars().all(allowed)
        && !real.contains("__")
        && !real.contains("_.")
        && !real.contains("._");
    reversible.then(|| real.replace('.', DOT))
}

/// The real name a received tool name stands for: a dotted name as given, or
/// the shown name read back with every `__` as `.`. `None` when the name
/// cannot be a shown name.
pub fn real_name(received: &str) -> Option<String> {
    if is_real_name(received) {
        return Some(received.to_owned());
    }
    let real = received.replace(DOT, ".");
    // Reading back is exact only for names `shown_name` produces; anything
    // else, such as a run of three underscores, is no tool's shown name.
    (shown_name(&real).as_deref() == Some(received)).then_some(real)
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

/// Text with every built-in tool name written in its shown form, longest
/// names first so no name is rewritten inside a longer one.
pub fn with_shown_builtin_names(text: &str, builtin_names: &[String]) -> String {
    let mut names: Vec<&String> = builtin_names.iter().collect();
    names.sort_unstable_by_key(|name| std::cmp::Reverse(name.len()));
    let mut text = text.to_owned();
    for name in names {
        if let Some(shown) = shown_name(name) {
            text = text.replace(name.as_str(), &shown);
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_dot_is_shown_as_a_double_underscore() {
        assert_eq!(
            shown_name("codemode.search").as_deref(),
            Some("codemode__search")
        );
        assert_eq!(
            shown_name("gateway-skills.read_file").as_deref(),
            Some("gateway-skills__read_file")
        );
        assert_eq!(
            shown_name("garage.buckets.list").as_deref(),
            Some("garage__buckets__list")
        );
        assert_eq!(
            shown_name("home_assistant_parents.get_state").as_deref(),
            Some("home_assistant_parents__get_state")
        );
    }

    #[test]
    fn names_that_would_not_read_back_keep_their_dots() {
        for real in [
            "garage.a:b",
            "garage.a b",
            "garage.é",
            "garage.a__b",
            "garage.a_.b",
            "garage.a._b",
            "garage._private",
            "garage.",
            ".garage",
            "no_dot",
        ] {
            assert_eq!(shown_name(real), None, "{real}");
        }
    }

    #[test]
    fn a_shown_name_reads_back_as_exactly_one_real_name() {
        for real in [
            "codemode.search",
            "garage.buckets.list",
            "garage.x_y",
            "garage.x.y",
            "docs.archive_delete",
            "docs_archive.delete",
            "garage.a..b",
            "garage.trailing_",
            "garage.status.",
            "a-b.c-d",
        ] {
            let shown = shown_name(real).unwrap_or_else(|| panic!("{real} has a shown name"));
            assert_eq!(real_name(&shown).as_deref(), Some(real), "{shown}");
        }
        // `docs` and `docs_archive` never share a name, and neither do
        // `x.y` and `x_y`.
        assert_eq!(
            real_name("docs__archive_delete").as_deref(),
            Some("docs.archive_delete")
        );
        assert_eq!(
            real_name("docs_archive__delete").as_deref(),
            Some("docs_archive.delete")
        );
        assert_eq!(real_name("garage__x_y").as_deref(), Some("garage.x_y"));
        assert_eq!(real_name("garage__x__y").as_deref(), Some("garage.x.y"));
        assert_eq!(
            real_name("garage.anything").as_deref(),
            Some("garage.anything")
        );
    }

    #[test]
    fn names_no_tool_is_shown_as_are_refused() {
        for received in ["missing_tool", "garage___x", "garage__", "__tool", ""] {
            assert_eq!(real_name(received), None, "{received}");
        }
    }

    #[test]
    fn built_in_names_in_text_are_written_in_their_shown_form() {
        let names = vec![
            "codemode.search".to_owned(),
            "codemode.search_all".to_owned(),
        ];
        assert_eq!(
            with_shown_builtin_names("use codemode.search_all or codemode.search.", &names),
            "use codemode__search_all or codemode__search."
        );
    }
}
