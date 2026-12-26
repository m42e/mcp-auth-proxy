# mcp-auth-proxy

A local proxy for MCP servers. It adds the credentials to each request, so your MCP clients do not
need to store them. Credentials come from 1Password, Bitwarden, KeePass, AWS Secrets Manager, or an
OAuth login in the browser.

## Getting started

1. Copy `config.example.toml` to `config.toml` and adapt it. The comments explain every option.
2. Check it: `mcp-auth-proxy --config config.toml --validate`
3. Start it: `mcp-auth-proxy --config config.toml`
4. Point your MCP client at `http://127.0.0.1:3100/<path_prefix>`.

`http://127.0.0.1:3100/settings` shows whether each server works. There you can also add servers and
create profiles. A profile offers only the tools you choose, at `/<profile>/<server>`.

Servers and profiles created there are saved in `data/`, next to the config file.

## When something does not work

Open `/settings` first: it lists every server with its last error. **Retry** tests it again, with a
freshly loaded credential if the old one was rejected. `--validate` runs the same checks on the
command line and exits with code 1 if any fail.

| Message | What to do |
|---|---|
| `could not get the credential: …` | The password manager failed; its own message follows. Often it is locked or signed out, or the reference is wrong. |
| `the upstream rejected the credential (HTTP 401)` | The secret was found but is not accepted. Check that it is current, and check `header` and `prefix` (many servers need `prefix = "Bearer"`). |
| `could not connect: …` | Wrong URL, or the server is down. |
| `no response within …s` | Raise `request_timeout_secs` for slow tools. |
| `the process '…' exited without answering` | A stdio server crashed; its last output follows. |
| `Login required` | Finish the login in the browser. If no window opened, use the link on the settings page. |
| `OAuth login was not completed …` | The login page was not answered within 5 minutes. Use **Retry**. |
| `the OAuth server is unavailable; your login is kept …` | Usually temporary. Try again later. |
| `host name '…' is not allowed` | Add the name to `allowed_hosts` in `[server]`. |
| `failed to parse …/servers.json` | The file is damaged. Fix it, or move it away to start empty. |

For more detail, set `log_mcp_traffic = true` for a server, or start the proxy with
`RUST_LOG=mcp_auth_proxy=debug`. Logged traffic may contain sensitive data.

## Security

The proxy has no login. Everyone who can reach its port can use all configured credentials, so keep
`host` on `127.0.0.1`. Requests from web pages on other sites are rejected.

The `encrypted_file` token storage only protects against casual access: its key is derived from the
host and user name. Prefer `keychain`.
