//! Every client sees every tool, built-in and upstream, under its shown name
//! and may call it by either that name or its dotted name. Tools that share a
//! shown name keep their dotted names.
use super::*;

const CODEMODE_ONLY: &str = "compact-client";

/// A built-in namespace with one tool that lists and answers without
/// authentication, so the test exercises only naming.
struct NamingBuiltin {
    namespace: &'static str,
    tool: &'static str,
}

#[async_trait]
impl waygate_mcp::BuiltinTools for NamingBuiltin {
    fn namespace(&self) -> &str {
        self.namespace
    }

    fn catalog(&self) -> waygate_mcp::BuiltinCatalog {
        let schema = Arc::new(json!({"type": "object"}).as_object().unwrap().clone());
        waygate_mcp::BuiltinCatalog::from_descriptor(
            self.describe(),
            vec![Tool::new(
                format!("{}.{}", self.namespace, self.tool),
                "naming stub tool; see codemode.search",
                schema,
            )],
        )
    }

    fn describe(&self) -> waygate_mcp::BuiltinSurfaceDescriptor {
        waygate_mcp::BuiltinSurfaceDescriptor {
            namespace: self.namespace.into(),
            required_scope: "mcp:invoke".into(),
            summary: "naming stub".into(),
            tools: vec![waygate_mcp::BuiltinToolDescriptor {
                name: self.tool.into(),
                description: "naming stub tool".into(),
                risk: RiskTier::Low,
                side_effects: false,
                pii: false,
            }],
        }
    }

    async fn list_tools(&self, _principal: Option<&waygate_oidc::Principal>) -> Vec<Tool> {
        self.catalog().definitions()
    }

    async fn call(
        &self,
        tool: &str,
        _arguments: Option<rmcp::model::JsonObject>,
        _principal: Option<&waygate_oidc::Principal>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        Ok(CallToolResult::success(vec![Content::text(format!(
            "builtin {tool}"
        ))]))
    }
}

fn listed_names(tools: &[Value]) -> Vec<String> {
    tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap().to_owned())
        .collect()
}

fn result_text(result: &Value) -> Option<&str> {
    result["result"]["content"][0]["text"].as_str()
}

fn naming_catalog() -> SharedCatalog {
    Arc::new(DemoCatalog {
        tool_names: Some(Arc::new(tokio::sync::RwLock::new(
            ["echo", "buckets.list", "weird name/1", "x.y", "x_y"]
                .map(str::to_owned)
                .to_vec(),
        ))),
        ..DemoCatalog::default()
    })
}

fn is_valid_shown_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

#[tokio::test]
async fn every_client_sees_and_calls_tools_by_their_shown_names() {
    let catalog = naming_catalog();
    let server = spawn_gateway_custom(
        StreamableHttpServerConfig::default().with_allowed_hosts(vec![ALLOWED_HOST.to_owned()]),
        move || {
            GatewayServer::new(catalog.clone())
                .with_builtin_tools(Arc::new(NamingBuiltin {
                    namespace: "codemode",
                    tool: "search",
                }))
                .with_builtin_tools(Arc::new(NamingBuiltin {
                    namespace: "codemode0",
                    tool: "ping",
                }))
        },
    )
    .await;
    let url = format!("http://{}/mcp", server.addr);
    let http = reqwest::Client::new();

    // Lists arrive sorted by the names the client receives. `demo.x.y` and
    // `demo.x_y` share the shown name `demo__x_y`, so both keep their dotted
    // names.
    let expected_names: Vec<String> = [
        "codemode0__ping",
        "codemode__search",
        "demo.x.y",
        "demo.x_y",
        "demo__buckets_list",
        "demo__echo",
        "demo__weird_name_1",
    ]
    .map(str::to_owned)
    .to_vec();

    for client in ["antigravity-client", "standard-client"] {
        let legacy = connect_named_client(server.addr, client).await;
        let legacy_names: Vec<String> = legacy
            .list_tools(None)
            .await
            .unwrap()
            .tools
            .iter()
            .map(|tool| tool.name.to_string())
            .collect();
        assert_eq!(legacy_names, expected_names, "{client} legacy list");
        let listed = legacy.list_tools(None).await.unwrap().tools;
        let ping = listed
            .iter()
            .find(|tool| tool.name == "codemode0__ping")
            .unwrap();
        // Built-in descriptions name other built-ins as the client registers
        // them.
        assert_eq!(
            ping.description.as_deref(),
            Some("naming stub tool; see codemode__search")
        );
        let stateless = stateless_response_json(
            stateless_post(&http, &url, 1, "tools/list", json!({}), client).await,
        )
        .await;
        let stateless_names = listed_names(stateless["result"]["tools"].as_array().unwrap());
        assert_eq!(stateless_names, expected_names, "{client} stateless list");
        for name in &stateless_names {
            assert!(
                is_valid_shown_name(name) || name.starts_with("demo.x"),
                "{name} is listed with a character some clients reject"
            );
        }

        assert!(
            legacy
                .peer_info()
                .unwrap()
                .instructions
                .as_deref()
                .unwrap()
                .contains(waygate_mcp::client_tool_names::GUIDANCE),
            "{client} legacy instructions"
        );
        let discovered = stateless_response_json(
            stateless_post(&http, &url, 2, "server/discover", json!({}), client).await,
        )
        .await;
        assert!(
            discovered["result"]["instructions"]
                .as_str()
                .unwrap()
                .contains(waygate_mcp::client_tool_names::GUIDANCE),
            "{client} stateless instructions"
        );

        // Shown and dotted names reach the same tool; tools sharing a shown
        // name stay callable by their dotted names.
        for (name, answer) in [
            ("codemode.search", "builtin search"),
            ("codemode__search", "builtin search"),
            ("demo.echo", "called demo.echo"),
            ("demo__echo", "called demo.echo"),
            ("demo__buckets_list", "called demo.buckets.list"),
            ("demo__weird_name_1", "called demo.weird name/1"),
            ("demo.x.y", "called demo.x.y"),
            ("demo.x_y", "called demo.x_y"),
        ] {
            let called = legacy.call_tool(CallToolRequestParams::new(name)).await;
            let called_ok = called.as_ref().is_ok_and(|result| {
                result.is_error != Some(true) && result.content[0].as_text().unwrap().text == answer
            });
            assert!(called_ok, "{client} legacy {name}: {called:?}");

            let called = stateless_response_json(
                stateless_post(
                    &http,
                    &url,
                    3,
                    "tools/call",
                    json!({"name": name, "arguments": {}}),
                    client,
                )
                .await,
            )
            .await;
            assert_eq!(
                result_text(&called),
                Some(answer),
                "{client} stateless {name}: {called}"
            );
        }

        // A name that matches no listed tool of its server reaches that
        // server under the rest of the name, so it gets the dotted call's
        // answer; this fixture accepts any `demo` tool.
        let forwarded = legacy
            .call_tool(CallToolRequestParams::new("demo__missing"))
            .await
            .unwrap();
        assert_eq!(
            forwarded.content[0].as_text().unwrap().text,
            "called demo.missing"
        );

        // A shared shown name is never guessed, and a shown name no server
        // owns answers like an unknown dotted name, naming only what the
        // client sent.
        for name in ["demo__x_y", "missing_tool"] {
            let missing = stateless_response_json(
                stateless_post(
                    &http,
                    &url,
                    4,
                    "tools/call",
                    json!({"name": name, "arguments": {}}),
                    client,
                )
                .await,
            )
            .await;
            assert_eq!(
                missing["error"]["data"]["error"], "tool_unavailable",
                "{name}: {missing}"
            );
            assert_eq!(missing["error"]["data"]["tool"], name, "{missing}");
        }
        // An unknown name in a built-in namespace gets that built-in's own
        // answer for the dotted name, again naming only what was sent.
        let dotted = stateless_response_json(
            stateless_post(
                &http,
                &url,
                5,
                "tools/call",
                json!({"name": "codemode.missing", "arguments": {}}),
                client,
            )
            .await,
        )
        .await;
        let shown = stateless_response_json(
            stateless_post(
                &http,
                &url,
                6,
                "tools/call",
                json!({"name": "codemode__missing", "arguments": {}}),
                client,
            )
            .await,
        )
        .await;
        assert_eq!(shown["error"]["code"], dotted["error"]["code"], "{shown}");
        assert_eq!(
            shown["error"]["message"].as_str(),
            dotted["error"]["message"]
                .as_str()
                .map(|message| message.replace("codemode.missing", "codemode__missing"))
                .as_deref(),
            "{shown}"
        );
        let _ = legacy.cancel().await;
    }
    server.shutdown().await;
}

#[tokio::test]
async fn instructions_name_builtins_as_clients_register_them() {
    let catalog: SharedCatalog = Arc::new(DemoCatalog::default());
    let server = spawn_gateway_custom(
        StreamableHttpServerConfig::default().with_allowed_hosts(vec![ALLOWED_HOST.to_owned()]),
        move || {
            GatewayServer::new(catalog.clone())
                .with_builtin_tools(Arc::new(NamingBuiltin {
                    namespace: "codemode",
                    tool: "search",
                }))
                .with_codemode_only_tools_clients(vec![CODEMODE_ONLY.to_owned()])
        },
    )
    .await;
    let url = format!("http://{}/mcp", server.addr);
    let http = reqwest::Client::new();

    let legacy = connect_named_client(server.addr, CODEMODE_ONLY).await;
    let legacy_instructions = legacy
        .peer_info()
        .unwrap()
        .instructions
        .clone()
        .unwrap_or_default();
    let discovered = stateless_response_json(
        stateless_post(&http, &url, 1, "server/discover", json!({}), CODEMODE_ONLY).await,
    )
    .await;
    let stateless_instructions = discovered["result"]["instructions"]
        .as_str()
        .unwrap()
        .to_owned();
    for instructions in [legacy_instructions, stateless_instructions] {
        // The Code Mode-only instructions name `codemode.search`; the client
        // registers it as `codemode__search`.
        assert!(instructions.contains("codemode__search"), "{instructions}");
        assert!(!instructions.contains("codemode.search"), "{instructions}");
        assert!(
            instructions.contains(waygate_mcp::client_tool_names::GUIDANCE),
            "{instructions}"
        );
    }
    let listed: Vec<String> = legacy
        .list_tools(None)
        .await
        .unwrap()
        .tools
        .iter()
        .map(|tool| tool.name.to_string())
        .collect();
    assert_eq!(listed, vec!["codemode__search".to_owned()]);
    let _ = legacy.cancel().await;
    server.shutdown().await;
}
