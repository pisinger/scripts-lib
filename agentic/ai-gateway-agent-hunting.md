# Azure AI Gateway Telemetry Hunting Queries

KQL and sample results reference from the blog post [Hunting Azure AI Gateway Telemetry post](https://pisinger.github.io/posts/azure-ai-gateway-telemetry-kql-hunting/). The full end-to-end run query is included here with its sample output, as well as the supporting queries in the same order as the post.

Run these workspace-table queries in the Log Analytics workspace linked to the Application Insights resource that receives the gateway observability stream. Application Insights Logs uses view names and does not recognize workspace tables such as `OTelSpans`. From Sentinel, prefix a table with `workspace("<linked-workspace-name>").` when querying another workspace. A diagnostic setting does not forward the gateway's `OTelSpans`, `OTelLogs` or `OTelEvents`, nor `AppGenAIContent`.

## Workspace table inventory


```kql
union *
| extend Source = coalesce(column_ifexists("AppRoleName", ""), column_ifexists("RoleName", ""))
| where Type != "Usage"
| summarize Records = count() by Type, Source
| order by Type asc, Records desc
```

## End-to-end agent run


```kql
// what agent runs did, across every table they touch - no resource names needed
let agentName = "";              // empty = any agent; or e.g. "ps-phishing-triage"
let traceIdOverride = "";        // a TraceId/OperationId pins one run and wins over agentName
let runCount = 1;                // how many of the latest runs to show
let showAll = false;             // true adds every gateway phase/policy record and all backend log lines
let agentRows = AppDependencies | where isnotempty(Properties["gen_ai.agent.name"]);
let agents = agentRows
    | summarize Agent = take_any(tostring(Properties["gen_ai.agent.name"])),
                Version = take_any(tostring(Properties["gen_ai.agent.version"])),
                AgentRole = take_any(AppRoleName) by TraceId = OperationId;
let latestRuns = agentRows
    | where Name startswith "invoke_agent"
    | where isempty(agentName) or tostring(Properties["gen_ai.agent.name"]) == agentName
    | top runCount by TimeGenerated desc
    | project OperationId;
let run = union (print OperationId = traceIdOverride | where isnotempty(traceIdOverride)),
                (latestRuns | where isempty(traceIdOverride));
let agentRoles = agents | where TraceId in (run) | distinct AgentRole;
union isfuzzy=true
    // agent: invoke, model chats, tool executions, tokens
    (agentRows
        | where OperationId in (run)
        | project TimeGenerated, TraceId = OperationId, Role = AppRoleName, Hop = "agent 🤖", Table = "AppDependencies", Step = Name,
                  Detail = coalesce(tostring(Properties["gen_ai.tool.name"]), tostring(Properties["gen_ai.response.model"])),
                  Status = iff(ResultCode == "0", "", ResultCode), DurationMs,
                  Extra = iff(isnotempty(Properties["gen_ai.usage.input_tokens"]),
                              strcat("tokens in/out ", tostring(Properties["gen_ai.usage.input_tokens"]), "/", tostring(Properties["gen_ai.usage.output_tokens"])), "")),
    // agent: which content was captured (flags only, never the content)
    (AppGenAIContent
        | where TraceId in (run)
        | project TimeGenerated, TraceId, Role = RoleName, Hop = "agent 🤖", Table = "AppGenAIContent",
                  Step = strcat("content ", tostring(Attributes["gen_ai.operation.name"])),
                  Detail = coalesce(tostring(Attributes["gen_ai.tool.name"]), ModelName), Status = "", DurationMs = real(null),
                  Extra = trim(" ", replace_regex(strcat_array(pack_array(
                        iff(isnotempty(InputMessages), "prompt", ""), iff(isnotempty(OutputMessages), "response", ""),
                        iff(isnotempty(ToolCallArguments), "tool-args", ""), iff(isnotempty(ToolCallResult), "tool-result", "")), " "), @" {2,}", " "))),
    // gateway (and any other OTLP source): model calls and tool calls, everything with showAll
    (OTelSpans
        | where TraceId in (run)
        | extend Op = tostring(Attributes["gen_ai.operation.name"]), Mcp = tostring(Attributes["mcp.method.name"])
        | where showAll or Kind == "Client" and (Op == "chat" or Mcp == "tools/call")
        | project TimeGenerated, TraceId, Role = RoleName, Hop = iff(RoleName endswith "apim-gateway", "gateway", "otel"), Table = "OTelSpans", Step = Name,
                  Detail = coalesce(tostring(Attributes["azure.ai_gateway.routing.backend"]), tostring(Attributes["gen_ai.tool.name"]),
                                    tostring(Attributes["azure.ai_gateway.policy.type"]), tostring(Attributes["azure.ai_gateway.phase"])),
                  Status = coalesce(tostring(Attributes["error.type"]), iff(ResultCode == "0", "", ResultCode)), DurationMs, Extra = ""),
    // gateway log records: status, denials, cost, consumer, caller
    (OTelLogs
        | where TraceId in (run)
        | project TimeGenerated, TraceId, Role = RoleName, Hop = iff(RoleName endswith "apim-gateway", "gateway", "otel"), Table = "OTelLogs",
                  Step = strcat("log ", tostring(Attributes["gen_ai.operation.name"])),
                  Detail = coalesce(tostring(Attributes["gen_ai.tool.name"]), tostring(Attributes["gen_ai.request.model"])),
                  Status = coalesce(tostring(Attributes["azure.ai_gateway.denial.code"]), tostring(Attributes["http.response.status_code"])),
                  DurationMs = real(null),
                  Extra = trim(" ", replace_regex(strcat_array(pack_array(
                        iff(isnotempty(Attributes["azure.ai_gateway.client.token.cost"]), strcat("cost ", tostring(Attributes["azure.ai_gateway.client.token.cost"]), " ", tostring(Attributes["azure.ai_gateway.currency"])), ""),
                        iff(isnotempty(Attributes["azure.ai_gateway.api_key_id"]), strcat("key ", tostring(Attributes["azure.ai_gateway.api_key_id"])), ""),
                        iff(isnotempty(Attributes["azure.ai_gateway.identity.claims.azp"]), strcat("azp ", substring(tostring(Attributes["azure.ai_gateway.identity.claims.azp"]), 0, 8)), "")), " "), @" {2,}", " "))),
    (OTelEvents
        | where TraceId in (run)
        | project TimeGenerated, TraceId, Role = RoleName, Hop = iff(RoleName endswith "apim-gateway", "gateway", "otel"), Table = "OTelEvents",
                  Step = Name, Detail = ExceptionType, Status = "exception", DurationMs = real(null), Extra = ExceptionMessage),
    // backend: every other component in the run - Function, Container App, App Service, …
    (AppRequests
        | where OperationId in (run) and AppRoleName !in (agentRoles)
        | project TimeGenerated, TraceId = OperationId, Role = AppRoleName, Hop = "backend 🔧", Table = "AppRequests", Step = Name, Detail = "",
                  Status = ResultCode, DurationMs, Extra = strcat("client ", ClientIP)),
    (AppDependencies
        | where OperationId in (run) and AppRoleName !in (agentRoles) and isempty(Properties["gen_ai.agent.name"])
        | project TimeGenerated, TraceId = OperationId, Role = AppRoleName, Hop = "downstream 🌐", Table = "AppDependencies",
                  Step = strcat(Type, " ", Target), Detail = Name, Status = ResultCode, DurationMs, Extra = ""),
    (AppExceptions
        | where OperationId in (run) and AppRoleName !in (agentRoles)
        | project TimeGenerated, TraceId = OperationId, Role = AppRoleName, Hop = "backend 🔧", Table = "AppExceptions",
                  Step = ProblemId, Detail = ExceptionType, Status = "exception", DurationMs = real(null), Extra = OuterMessage),
    // downstream: HTTP calls the backend only logged as log lines (e.g. Python/httpx in Functions)
    (AppTraces
        | where OperationId in (run) and AppRoleName !in (agentRoles)
        | where showAll or Message startswith "HTTP Request:"
        | extend Url = extract(@"https://\S+", 0, Message)
        | project TimeGenerated, TraceId = OperationId, Role = AppRoleName, Hop = iff(isnotempty(Url), "downstream 🌐", "backend 🔧"), Table = "AppTraces",
                  Step = iff(isnotempty(Url), strcat(extract(@"HTTP Request: (\w+)", 1, Message), " ", tostring(parse_url(Url).Host)), substring(Message, 0, 60)),
                  Detail = iff(isnotempty(Url), tostring(split(tostring(parse_url(Url).Path), "?")[0]), ""),
                  Status = extract(@"HTTP/[\d.]+ (\d{3})", 1, Message), DurationMs = real(null), Extra = "")
| join kind=leftouter (agents | project TraceId, Agent, Version) on TraceId    // agent name and version on every row
| extend Status = case(
        Status matches regex @"^2\d\d$" or Status in~ ("OK", "Succeeded", "True"), strcat("✅ ", Status),
        isnotempty(Status), strcat("⛔ ", Status),     // 4xx/5xx, denial codes, error types, exceptions
        "")
| extend HopOrder = case(Hop == "agent 🤖", 1, Hop in ("gateway", "otel"), 2, Hop == "backend 🔧", 3, 4)   // layer order for equal timestamps
| order by TraceId, TimeGenerated asc, HopOrder asc
| project TimeGenerated, Agent, Version, TraceId, Hop, Role, Table, Step, Detail, Status, DurationMs = round(DurationMs, 0), Extra
```


Sample result from the original post:


```text
TimeGenerated | Agent              | Hop           | Role           | Table           | Step                           | Detail                         | Status | DurationMs | Extra
--------------|--------------------|---------------|----------------|-----------------|--------------------------------|--------------------------------|--------|------------|---------------------------------
09:05:23      | ps-phishing-triage | agent 🤖      | responsesapi   | AppDependencies | invoke_agent                   | gpt-5-6-luna                   |        |      25709 |
09:05:23      | ps-phishing-triage | agent 🤖      | responsesapi   | AppGenAIContent | content invoke_agent           | gpt-5-6-luna                   |        |            | prompt response
09:05:23      | ps-phishing-triage | gateway       | apim-gateway   | OTelSpans       | chat gpt-5.6-luna              | gpt-5-6-luna                   |        |       1762 |
09:05:25      | ps-phishing-triage | gateway       | apim-gateway   | OTelLogs        | log chat                       | gpt-5-6-luna                   | ✅ 200 |            | cost 0.00032134 USD azp 14b66384
09:05:25      | ps-phishing-triage | gateway       | apim-gateway   | OTelSpans       | tools/call investigate_email   | investigate_email              |        |       1794 |
09:05:26      | ps-phishing-triage | backend 🔧    | func-mcp-phish | AppRequests     | investigate_email              |                                | ✅ 200 |       1763 | client 192.168.0.1
09:05:26      | ps-phishing-triage | downstream 🌐 | func-mcp-phish | AppTraces       | GET graph.microsoft.com        | /v1.0/security/incidents/6836  | ✅ 200 |            |
09:05:26      | ps-phishing-triage | downstream 🌐 | func-mcp-phish | AppTraces       | POST graph.microsoft.com       | /v1.0/security/runHuntingQuery | ✅ 200 |            |
09:05:26      | ps-phishing-triage | downstream 🌐 | func-mcp-phish | AppTraces       | POST graph.microsoft.com       | /v1.0/security/runHuntingQuery | ✅ 200 |            |
09:05:27      | ps-phishing-triage | downstream 🌐 | func-mcp-phish | AppTraces       | POST graph.microsoft.com       | /v1.0/security/runHuntingQuery | ✅ 200 |            |
09:05:27      | ps-phishing-triage | gateway       | apim-gateway   | OTelLogs        | log execute_tool               | investigate_email              | ✅ 200 |            | key foundry-phishing-triage
09:05:27      | ps-phishing-triage | agent 🤖      | responsesapi   | AppDependencies | execute_tool investigate_email | investigate_email              |        |       3744 |
09:05:27      | ps-phishing-triage | agent 🤖      | responsesapi   | AppGenAIContent | content execute_tool           | investigate_email              |        |            | tool-result
09:05:27      | ps-phishing-triage | gateway       | apim-gateway   | OTelSpans       | chat gpt-5.6-luna              | gpt-5-6-luna                   |        |       4230 |
09:05:32      | ps-phishing-triage | gateway       | apim-gateway   | OTelLogs        | log chat                       | gpt-5-6-luna                   | ✅ 200 |            | cost 0.00060578 USD azp 14b66384
09:05:35      | ps-phishing-triage | gateway       | apim-gateway   | OTelSpans       | tools/call get_incident        | get_incident                   |        |        466 |
09:05:35      | ps-phishing-triage | backend 🔧    | func-mcp-phish | AppRequests     | get_incident                   |                                | ✅ 200 |        460 | client 192.168.0.1
09:05:36      | ps-phishing-triage | downstream 🌐 | func-mcp-phish | AppTraces       | GET graph.microsoft.com        | /v1.0/security/incidents/6836  | ✅ 200 |            |
09:05:36      | ps-phishing-triage | gateway       | apim-gateway   | OTelLogs        | log execute_tool               | get_incident                   | ✅ 200 |            | key foundry-phishing-triage
09:05:36      | ps-phishing-triage | agent 🤖      | responsesapi   | AppDependencies | execute_tool get_incident      | get_incident                   |        |       1112 |
09:05:36      | ps-phishing-triage | agent 🤖      | responsesapi   | AppGenAIContent | content execute_tool           | get_incident                   |        |            | tool-result
09:05:36      | ps-phishing-triage | gateway       | apim-gateway   | OTelSpans       | chat gpt-5.6-luna              | gpt-5-6-luna                   |        |       1908 |
09:05:37      | ps-phishing-triage | agent 🤖      | responsesapi   | AppGenAIContent | content execute_tool           | run_hunting_query              |        |            | tool-args tool-result
09:05:37      | ps-phishing-triage | agent 🤖      | responsesapi   | AppDependencies | execute_tool run_hunting_query | run_hunting_query              |        |       6460 |
09:05:38      | ps-phishing-triage | gateway       | apim-gateway   | OTelLogs        | log chat                       | gpt-5-6-luna                   | ✅ 200 |            | cost 0.00059974 USD azp 14b66384
09:05:41      | ps-phishing-triage | gateway       | apim-gateway   | OTelSpans       | tools/call run_hunting_query   | run_hunting_query              |        |        755 |
09:05:41      | ps-phishing-triage | backend 🔧    | func-mcp-phish | AppRequests     | run_hunting_query              |                                | ✅ 200 |        750 | client 192.168.0.1
09:05:42      | ps-phishing-triage | downstream 🌐 | func-mcp-phish | AppTraces       | POST graph.microsoft.com       | /v1.0/security/runHuntingQuery | ✅ 200 |            |
09:05:42      | ps-phishing-triage | gateway       | apim-gateway   | OTelLogs        | log execute_tool               | run_hunting_query              | ✅ 200 |            | key foundry-phishing-triage
09:05:42      | ps-phishing-triage | gateway       | apim-gateway   | OTelSpans       | chat gpt-5.6-luna              | gpt-5-6-luna                   |        |       6722 |
09:05:45      | ps-phishing-triage | agent 🤖      | responsesapi   | AppGenAIContent | content chat                   | gpt-5-6-luna                   |        |            | prompt response
09:05:45      | ps-phishing-triage | agent 🤖      | responsesapi   | AppDependencies | chat gpt-5-6-luna              | gpt-5-6-luna                   |        |       4239 |
09:05:49      | ps-phishing-triage | gateway       | apim-gateway   | OTelLogs        | log chat                       | gpt-5-6-luna                   | ✅ 200 |            | cost 0.00141582 USD azp 14b66384
```

## Which tools did the agent call?


```kql
OTelSpans
| where RoleName == "[api-management]/apim-gateway"
| where Attributes["mcp.method.name"] == "tools/call" and Kind == "Client"
| project TimeGenerated, ClientIP, Tool = tostring(Attributes["gen_ai.tool.name"]),
          ToolServer = tostring(split(Attributes["azure.ai_gateway.mcp.backend.id"], "_")[1]),
          DurationMs = round(DurationMs, 0), TraceId
| order by TimeGenerated asc
```


Sample result from the original post:


```text
TimeGenerated       | ClientIP | Tool                          | ToolServer     | DurationMs | TraceId
--------------------|----------|-------------------------------|----------------|------------|----------
2026-11-18 16:26:27 | 0.0.0.0  | list_email_threat_submissions | func-mcp-phish |       4344 | ea8d9338…
2026-11-18 16:37:24 | 0.0.0.0  | list_reported_emails          | func-mcp-phish |       1106 | 117bc3cb…
2026-11-18 16:37:30 | 0.0.0.0  | list_email_threat_submissions | func-mcp-phish |       2787 | 117bc3cb…
2026-11-18 16:37:33 | 0.0.0.0  | lookup_threat_intel           | func-mcp-phish |        773 | 117bc3cb…
```

## Tool calls per agent run


```kql
OTelSpans
| where RoleName == "[api-management]/apim-gateway"
| where Attributes["mcp.method.name"] == "tools/call" and Kind == "Client"
| summarize Start = min(TimeGenerated), ToolCalls = count(),
            Tools = make_set(tostring(Attributes["gen_ai.tool.name"])),
            TotalToolMs = round(sum(DurationMs), 0) by TraceId
| order by Start asc
```


Sample result from the original post:


```text
TraceId   | Start               | ToolCalls | Tools                                                                 | TotalToolMs
----------|---------------------|-----------|-----------------------------------------------------------------------|------------
ea8d9338… | 2026-11-18 16:26:27 |         1 | ["list_email_threat_submissions"]                                     |        4344
117bc3cb… | 2026-11-18 16:37:24 |         3 | ["list_reported_emails","list_email_threat_submissions","lookup_th…"] |        4665
```

## Usage and latency per tool


```kql
OTelSpans
| where RoleName == "[api-management]/apim-gateway"
| where Attributes["mcp.method.name"] == "tools/call" and Kind == "Client"
| extend Tool = tostring(Attributes["gen_ai.tool.name"])
| summarize Calls = count(), Runs = dcount(TraceId),
            P50Ms = round(percentile(DurationMs, 50), 0), P95Ms = round(percentile(DurationMs, 95), 0),
            LastSeen = max(TimeGenerated) by Tool
| order by Calls desc
```


Sample result from the original post:


```text
Tool                          | Calls | Runs | P50Ms | P95Ms | LastSeen
------------------------------|-------|------|-------|-------|--------------------
run_hunting_query             |     9 |    2 |   353 |   833 | 2026-11-18 17:50:03
investigate_email             |     3 |    3 |  2984 |  3012 | 2026-11-18 17:56:40
list_email_threat_submissions |     3 |    3 |  2803 |  4344 | 2026-11-18 17:52:18
get_incident                  |     3 |    3 |   418 |   491 | 2026-11-18 17:56:44
get_analyzed_email            |     2 |    2 |  1175 |  2014 | 2026-11-18 17:49:50
lookup_threat_intel           |     2 |    2 |   773 |  1076 | 2026-11-18 17:52:25
```

## Gateway span to function execution, end to end


```kql
OTelSpans
| where RoleName == "[api-management]/apim-gateway"
| where Attributes["mcp.method.name"] == "tools/call" and Kind == "Client"
| project GwStart = TimeGenerated, GwEnd = TimeGenerated + DurationMs * 1ms,
          Tool = tostring(Attributes["gen_ai.tool.name"]), GatewayMs = round(DurationMs, 0), TraceId
| join kind=inner (
    AppRequests
    | where AppRoleName == "func-mcp-phish"
    | project FnStart = TimeGenerated, Tool = Name, FunctionMs = round(DurationMs, 0), FunctionResult = ResultCode, TraceId = OperationId
  ) on TraceId, Tool
| where FnStart between (GwStart .. GwEnd)
| project TimeGenerated = GwStart, Tool, GatewayMs, FunctionMs, OverheadMs = GatewayMs - FunctionMs, FunctionResult, TraceId
| order by TimeGenerated desc
```


Sample result from the original post:


```text
TimeGenerated       | Tool                   | GatewayMs | FunctionMs | OverheadMs | FunctionResult | TraceId
--------------------|------------------------|-----------|------------|------------|----------------|----------
2026-11-18 17:57:01 | run_hunting_query      |       208 |        203 |          5 | 200            | 32fc745f…
2026-11-18 17:56:58 | get_analyzed_email     |      1552 |       1529 |         23 | 200            | 32fc745f…
2026-11-18 17:56:52 | search_analyzed_emails |      1575 |       1570 |          5 | 200            | 32fc745f…
2026-11-18 17:56:49 | get_reported_email     |      1534 |       1527 |          7 | 200            | 32fc745f…
2026-11-18 17:56:44 | get_incident           |       418 |        410 |          8 | 200            | 32fc745f…
2026-11-18 17:56:40 | investigate_email      |      2984 |       2965 |         19 | 200            | 32fc745f…
```


Two things I take from this. The gateway adds single- to low double-digit milliseconds per call in this setup - not a reason to skip it. And the join is the part that makes the gateway useful for investigation: from a tool name in the gateway span, I land on the function's own logs for that exact call.


A tool that suddenly shows up in an agent's traffic is worth a look - a new tool on the server, or an agent behaving differently than before:

## Tools seen for the first time


```kql
let lookback = 14d;
let recent = 1d;
OTelSpans
| where TimeGenerated > ago(lookback)
| where RoleName == "[api-management]/apim-gateway"
| where Attributes["mcp.method.name"] == "tools/call" and Kind == "Client"
| extend Tool = tostring(Attributes["gen_ai.tool.name"])
| summarize FirstSeen = min(TimeGenerated), Calls = count() by Tool
| where FirstSeen > ago(recent)
| order by FirstSeen asc
```


On day one every tool is "new", so the output isn't interesting yet - the value comes once there's a baseline. With a static tool list on the tool server, this pairs well with the review step: a first-seen tool should map to a deliberate change in the allow-list.



The auth experiments from the [governance post](/posts/foundry-agent-mcp-tools-azure-ai-gateway-agent-365/) are all there too. `error.type` on the gateway's internal `inbound` span tells you why a request was rejected, and Entra-authenticated requests carry the caller's `azp`, `oid` and `tid` claims:

## Rejected calls: error type and phase


```kql
OTelSpans
| where RoleName == "[api-management]/apim-gateway"
| where isnotempty(Attributes["error.type"])
| summarize Count = count() by ErrorType = tostring(Attributes["error.type"]),
                               Phase = tostring(Attributes["azure.ai_gateway.phase"])
```


Sample result from the original post:


```text
ErrorType           | Phase   | Count
--------------------|---------|------
TokenNotPresent     | inbound |     3
Invalid JWT.        | inbound |     3
AuthorizationDenied | inbound |     2
OperationNotFound   | backend |     7
```

## Rejected calls: caller and request


```kql
OTelSpans
| where RoleName == "[api-management]/apim-gateway" and Kind == "Server"
| where ResultCode in ("401", "403")
| summarize Failures = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)
    by ResultCode = strcat("⛔ ", ResultCode), ClientIP, Caller = coalesce(tostring(Attributes["azure.ai_gateway.identity.claims.azp"]), "<no token>"), Name
```


Sample result from the original post:


```text
ResultCode | ClientIP | Caller                               | Name                                         | Failures | FirstSeen           | LastSeen
-----------|----------|--------------------------------------|----------------------------------------------|----------|---------------------|--------------------
⛔ 401     | 0.0.0.0  | <no token>                           | POST /default/toolservers/func-mcp-phish/mcp |        6 | 2026-11-18 16:24:38 | 2026-11-18 16:25:15
⛔ 403     | 0.0.0.0  | 04b07795-8ddb-461a-bbee-02f9e1bf7b46 | POST /default/toolservers/func-mcp-phish/mcp |        2 | 2026-11-18 16:25:16 | 2026-11-18 16:25:18
⛔ 403     | 0.0.0.0  | 14b66384-6808-4a88-9c85-9c86dfd129c6 | POST /default/models/*                       |        1 | 2026-11-18 18:16:47 | 2026-11-18 18:16:47
```


The tool-server `403` rows are my Entra-token attempts - `04b07795-…` is the well-known Azure CLI app ID. The model `403` is the Foundry project's managed identity before it had `AI Gateway Models User`, from the [model section of the governance post](/posts/foundry-agent-mcp-tools-azure-ai-gateway-agent-365/). That's the kind of detail I want for an agent tool plane: a denied tool request with a caller identity attached, in the same workspace I'd already hunt in. Bin it by `5m` and it becomes a simple brute-force or misconfigured-client alert.



Once the agent uses a connected model through the gateway, every model call gets its own span with the routing decision attached:

## Model calls and routing


```kql
OTelSpans
| where RoleName == "[api-management]/apim-gateway"
| where Attributes["gen_ai.operation.name"] == "chat" and Kind == "Client"
| project TimeGenerated, Model = tostring(Attributes["gen_ai.response.model"]),
          Backend = tostring(Attributes["azure.ai_gateway.routing.backend"]),
          Attempt = toint(Attributes["azure.ai_gateway.routing.attempt"]),
          DurationMs = round(DurationMs, 0), TraceId
| order by TimeGenerated desc
```


Sample result from the original post:


```text
TimeGenerated       | Model        | Backend                     | Attempt | DurationMs | TraceId
--------------------|--------------|-----------------------------|---------|------------|----------
2026-11-18 18:22:21 | gpt-5.6-luna | fdyphish43d8ba/gpt-5-6-luna |       1 |       1239 | 5a214cc8…
2026-11-18 18:22:16 | gpt-5.6-luna | fdyphish43d8ba/gpt-5-6-luna |       1 |       1398 | e80b5bd5…
2026-11-18 18:21:29 | gpt-5.6-luna | fdyphish43d8ba/gpt-5-6-luna |       1 |       1889 | 6997883f…
```

## Model request cost and caller identity


```kql
OTelLogs
| where RoleName == "[api-management]/apim-gateway"
| where Attributes["gen_ai.operation.name"] == "chat"
| extend Code = toint(Attributes["http.response.status_code"])
| project TimeGenerated, Status = strcat(iff(Code between (200 .. 299), "✅ ", "⛔ "), Code),
          Model = tostring(Attributes["gen_ai.request.model"]),
          CallerAppId = tostring(Attributes["azure.ai_gateway.identity.claims.azp"]),
          CallerOid = tostring(Attributes["azure.ai_gateway.identity.claims.oid"]),
          Cost = todouble(Attributes["azure.ai_gateway.client.token.cost"]),
          Currency = tostring(Attributes["azure.ai_gateway.currency"]), TraceId
| order by TimeGenerated desc
```


Sample result from the original post:


```text
TimeGenerated       | Status | Model                       | CallerAppId | CallerOid | Cost       | Currency | TraceId
--------------------|--------|-----------------------------|-------------|-----------|------------|----------|----------
2026-11-18 18:58:22 | ✅ 200 | fdyphish43d8ba/gpt-5-6-luna | 14b66384…   | c2aa9675… |  0.0032488 | USD      | bc7932ca…
2026-11-18 18:58:10 | ✅ 200 | fdyphish43d8ba/gpt-5-6-luna | 14b66384…   | c2aa9675… | 0.00152492 | USD      | bc7932ca…
2026-11-18 18:58:06 | ✅ 200 | fdyphish43d8ba/gpt-5-6-luna | 14b66384…   | c2aa9675… | 0.00180994 | USD      | bc7932ca…
```

## Agent token usage and gateway cost


```kql
let tokens = AppDependencies
    | where AppRoleName == "responsesapi"
    | where isnotempty(Properties["gen_ai.usage.input_tokens"])
    | summarize Agent = take_any(tostring(Properties["gen_ai.agent.name"])),
                Version = take_any(tostring(Properties["gen_ai.agent.version"])),
                Model = take_any(tostring(Properties["gen_ai.response.model"])),
                InputTokens = sum(tolong(Properties["gen_ai.usage.input_tokens"])),
                CachedTokens = sum(tolong(Properties["gen_ai.usage.cache_read.input_tokens"])),
                OutputTokens = sum(tolong(Properties["gen_ai.usage.output_tokens"])),
                Start = min(TimeGenerated) by TraceId = OperationId;
let gw = OTelLogs
    | where RoleName == "[api-management]/apim-gateway"
    | where Attributes["gen_ai.operation.name"] == "chat"
    | summarize GatewayModelCalls = count(),
                GatewayCost = round(sum(todouble(Attributes["azure.ai_gateway.client.token.cost"])), 4) by TraceId;
tokens
| join kind=leftouter gw on TraceId
| project Start, Agent, Version, Model, InputTokens, CachedTokens, OutputTokens,
          GatewayModelCalls = coalesce(GatewayModelCalls, 0), GatewayCost, TraceId
| order by Start desc
```


Sample result from the original post:


```text
Start               | Agent              | Version | Model                                          | InputTokens | CachedTokens | OutputTokens | GatewayModelCalls | GatewayCost
--------------------|--------------------|---------|------------------------------------------------|-------------|--------------|--------------|-------------------|------------
2026-11-18 18:57:17 | ps-phishing-triage |      10 | ps-brave-dawn-5755/fdyphish43d8ba/gpt-5-6-luna |        9352 |         9197 |          175 |                 1 |      0.0004
2026-11-18 18:22:22 | ps-phishing-triage |      10 | ps-brave-dawn-5755/fdyphish43d8ba/gpt-5-6-luna |        9315 |         9216 |           14 |                 2 |      0.0005
2026-11-18 18:02:31 | ps-phishing-triage |       7 | gpt-5.6-luna-2026-07-09                        |        9347 |         9276 |           83 |                 0 |
```


The last row is the useful one: version 7 still calls the deployment directly, so the gateway saw no model call and has no cost for it. `GatewayModelCalls == 0` on a run with tokens is exactly the bypass check from the [governance post](/posts/foundry-agent-mcp-tools-azure-ai-gateway-agent-365/), in query form. Not every agent span carries `gen_ai.usage.*` in my data, so treat the token sums as "when available", not as billing.

The third source is **`genAIContent`** (`AppGenAIContent` in the workspace). Foundry tracing puts the actual content there - prompts, model responses, system instructions, tool arguments and tool results - next to `agentName`, `agentId` and `modelName`. For a phishing agent that means email bodies, URLs and hunting results. You don't have to read the content to get value from the table; the metadata is enough for an inventory:

## Captured AI content inventory


```kql
AppGenAIContent
| extend Operation = tostring(Attributes["gen_ai.operation.name"]),
         InputTruncated = tobool(Attributes["gen_ai.input.messages.truncated"]),
         OutputTruncated = tobool(Attributes["gen_ai.output.messages.truncated"]),
         TruncationReason = tostring(Attributes["gen_ai.output.messages.truncation_reason"])
| summarize Records = count(),
            WithPrompts = countif(isnotempty(InputMessages)), WithResponses = countif(isnotempty(OutputMessages)),
            WithToolResults = countif(isnotempty(ToolCallResult)),
            Truncated = countif(InputTruncated or OutputTruncated),
            TruncationReasons = make_set_if(TruncationReason, isnotempty(TruncationReason))
    by AgentName, Model = coalesce(ModelName, "-"), Operation
| order by Records desc
```


Sample result from the original post:


```text
AgentName          | Model                                          | Operation    | Records | WithPrompts | WithResponses | WithToolResults | Truncated | TruncationReasons
-------------------|------------------------------------------------|--------------|---------|-------------|---------------|-----------------|-----------|------------------
ps-phishing-triage | -                                              | execute_tool |      45 |           0 |             0 |              45 |         0 | []
ps-phishing-triage | ps-brave-dawn-5755/fdyphish43d8ba/gpt-5-6-luna | invoke_agent |      15 |          15 |            15 |               0 |         3 | ["size_limit"]
ps-phishing-triage | ps-brave-dawn-5755/fdyphish43d8ba/gpt-5-6-luna | chat         |      14 |          14 |            14 |               0 |         3 | []
ps-phishing-triage | gpt-5.6-luna-2026-07-09                        | invoke_agent |       2 |           2 |             2 |               0 |         0 | []
```
