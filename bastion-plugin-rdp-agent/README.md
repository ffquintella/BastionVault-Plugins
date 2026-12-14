# bastion-plugin-rdp-agent

The RDP worker behind the MCP tool `bv_resource_rdp_act`
([features/mcp-brokered-sessions.md](https://github.com/ffquintella/BastionVault/blob/main/features/mcp-brokered-sessions.md)
§7, T138). A long-lived, concurrent process plugin (ABI 1.4) hosting IronRDP
outside the vault process.

One `write v2/rdp/act` invocation is one agent call:

1. TCP to the `ip:port` the vault checked, and nowhere else.
2. X.224 offering CredSSP (NLA) only.
3. TLS; the profile's certificate pin is checked inside the handshake.
4. Only then `resource_rdp_credential` releases the login, once.
5. CredSSP (NTLM), activation at exactly 1280×800.
6. The confirmed actions, a settled frame, disconnect.

Through a Rustion bastion (`target.route = "bastion"`, §7.7) steps 2-5
change: X.224 offers TLS only and carries the vault's single-use ticket as
`Cookie: mstshash=<ticket>`; TLS is pinned to the bastion listener; no login
is released (the invocation carries no grant) and no CredSSP runs, because
the bastion logs on to the target itself. The answer says `rustion-tls`.

The answer is the frame as raw RGB, zlib and base64; the vault encodes the PNG.
Errors are `{"error": "<code>: <message>"}`; `docs/api.md` lists the codes.

## Build, register, test

```bash
make plugins-process             # target/<triple>/release/bastion-plugin-rdp-agent
make plugins-pack                # dist/bastion-plugin-rdp-agent.bvplugin
make test-rdp-agent              # unit + end-to-end tests, dependency ban
```

Register `plugin.toml` with the binary, then approve the plugin's
`resource-credentials` grant (`v2/sys/plugins/rdp-agent/grants/resource-credentials`).
Exactly one RDP worker may be registered.

The end-to-end tests run an IronRDP NLA server in the test process, and for
the bastion leg a relay standing in for Rustion's RDP listener in front of a
TLS-only IronRDP server. They exercise neither a Windows host nor a real
Rustion; see §7.6 and §7.7 of the spec for what that leaves unverified.
