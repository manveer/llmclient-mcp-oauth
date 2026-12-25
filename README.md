# MCP OAuth with Client ID Metadata Documents

Companion to [MCP OAuth after DCR](https://llmclient.dev/mcp-oauth/).

This example uses an isolated, loopback-only Keycloak realm and the official MCP Python SDK. Its public client metadata document uses HTTPS. Its authorization server and MCP endpoint use local HTTP only for the development build; production services need HTTPS and an appropriate admission policy.

The stable document URL is the client ID. It identifies this demonstration client, not the authenticity of every process that might use a native callback. Do not copy the GitHub-wide trust rule into a production authorization server.

The repository is being prepared and tested alongside the guide. Recorded results and full commands will be added after the run; no authenticated result is claimed by this initial metadata-hosting commit.
