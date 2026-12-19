//! MCP adapter: exposes the gateway's tool catalogue over the Model Context Protocol.
//!
//! One `ErgonMcpServer` serves one authenticated principal (one MCP session). Tool denials
//! are returned as tool errors with a code and an explanation, so the agent can adapt its
//! plan instead of failing the protocol exchange.

use std::sync::Arc;

use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, Implementation, ListToolsResult,
    PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool, ToolAnnotations,
};
use rmcp::service::{RequestContext, RoleServer};
use rmcp::{ErrorData, ServerHandler};
use serde_json::{Value, json};

use sensifai_application::AuthenticationContext;

use crate::catalog::TOOLS;
use crate::gateway::Gateway;

pub const SERVER_NAME: &str = "ergon-mcp";

const INSTRUCTIONS: &str = "Ergon MCP connects you to an industrial site. Call `my_permissions` \
first: the site's administrators decide what you may do, per asset and tag. Read tools return \
data quality with every value; treat anything not Good as unreliable. Write tools may run at \
once or wait for human approval; follow them with `get_action_status`. Safety systems are never \
accessible. Never retry a denied action by other means; explain the denial to the user instead.";

#[derive(Clone)]
pub struct ErgonMcpServer {
    gateway: Arc<Gateway>,
    auth: AuthenticationContext,
}

impl ErgonMcpServer {
    pub fn new(gateway: Arc<Gateway>, auth: AuthenticationContext) -> Self {
        Self { gateway, auth }
    }
}

pub fn tool_list() -> Vec<Tool> {
    TOOLS
        .iter()
        .map(|spec| {
            let schema = match (spec.schema)() {
                Value::Object(map) => map,
                _ => serde_json::Map::new(),
            };
            let writes = spec.risk.is_write();
            let mut tool = Tool::new(spec.name, spec.description, Arc::new(schema));
            tool.title = Some(spec.title.to_string());
            tool.with_annotations(
                ToolAnnotations::with_title(spec.title)
                    .read_only(!writes)
                    .destructive(writes)
                    .idempotent(!writes)
                    .open_world(false),
            )
        })
        .collect()
}

impl ServerHandler for ErgonMcpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(SERVER_NAME, env!("CARGO_PKG_VERSION")))
            .with_instructions(INSTRUCTIONS)
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult {
            tools: tool_list(),
            ..Default::default()
        })
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let args = request.arguments.map(Value::Object);
        let result = match self
            .gateway
            .call_tool(&self.auth, &request.name, args)
            .await
        {
            Ok(value) => CallToolResult::structured(value),
            Err(e) => CallToolResult::structured_error(json!({
                "error_code": e.code,
                "message": e.message,
            })),
        };
        Ok(result.into())
    }
}
