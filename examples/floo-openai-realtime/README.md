# Floo + Agent Vault + OpenAI Realtime

Minimal end-to-end example, modeled on the
[Daytona example](../daytona-openai-realtime/) with the sandbox provider
swapped for [Floo](https://getfloo.com):

- creates a Floo sandbox from `docker:28.3.3-dind` using the
  [`floo-sandbox`](https://pypi.org/project/floo-sandbox/) Python SDK
- clones and builds the configured Agent Vault repo/ref inside the sandbox
- runs Agent Vault with the transparent MITM proxy enabled
- stores `OPENAI_API_KEY` in Agent Vault
- mints a scoped proxy session
- runs a nested agent container with egress locked to Agent Vault ports only
- connects to OpenAI Realtime WebSocket through Agent Vault
- prints actual model output
- verifies direct egress is blocked

Floo runs isolated code-execution sandboxes through its API: a sandbox's
files need no machine, and a micro-VM attaches only while a command runs.
The `floo-sandbox` SDK mirrors Modal's Python `Sandbox` API, so the
orchestrator is short: look up an app, create a sandbox, `exec` the same
in-sandbox script the Daytona example runs, then terminate the sandbox.

## Run

```bash
cp .env.example .env
# fill FLOO_API_KEY and OPENAI_API_KEY
pip install -r requirements.txt
python run.py
```

Expected output:

```text
OPENAI_REALTIME_RESULT={"ok":true,"directEgress":"BLOCKED","output":"I'm an AI assistant here to help you with anything you need.","status":"completed"}
```

The agent container receives a dummy `OPENAI_API_KEY`. Agent Vault injects the real key during the WebSocket handshake.

Set `AGENT_VAULT_REPO` and `AGENT_VAULT_REF` to test a different fork or branch.

## Notes

- The Floo sandbox SDK reads `FLOO_API_KEY` from the environment. If the key
  belongs to a person rather than a single org, also set `FLOO_ORG_ID` to the
  org the sandbox should be created in.
- The in-sandbox script is the Daytona example's script, unchanged. Only the
  outer provisioning step differs: `daytona.create(...)` /
  `sandbox.process.executeCommand(...)` / `daytona.delete(...)` become
  `Sandbox.create(...)` / `sandbox.exec(...)` / `sandbox.terminate()` from
  `floo_sandbox`, and the Daytona resource request (2 CPU, 4 GB) maps to
  `cpu=2, memory=4096`.
