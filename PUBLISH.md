# Publishing `toolresolve-mcp` to npm & the Official MCP Registry

`package.json` (`mcpName: "io.github.lipw2018/toolresolve-mcp"`) and `server.json` are pre-configured for the Official Model Context Protocol Registry.

## Step 1 — Publish to npm

```bash
npm test
npm login && npm publish --access public
```

## Step 2 — Publish `server.json` to the Official MCP Registry

Authenticate with GitHub (`lipw2018`) and publish using `mcp-publisher`:

```bash
mcp-publisher login github && mcp-publisher publish
```

*(If `mcp-publisher` is not installed globally, install via `brew install mcp-publisher` or run `npx -y @modelcontextprotocol/registry-publisher` / official release binary from `https://github.com/modelcontextprotocol/registry/releases`.)*

## Step 3 — Verify Registry Listing

```bash
curl -s "https://registry.modelcontextprotocol.io/v0/servers?search=toolresolve-mcp" | jq .
```
