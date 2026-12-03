# Connecting a client

The gateway speaks the OpenAI chat API on loopback:

```
http://127.0.0.1:8088/v1
```

The model name can be anything. llama-server is already started with one model file, and the
gateway does not choose a model from that field. An API key, when `gateway.api_key_env` is set, is
sent as `Authorization: Bearer <token>`.

Keep that token in a vault. `silo.toml` only names the variable, and a client only reads the
variable. The token does not belong in `silo.toml`, a systemd unit, a client config, or shell
history. Generate one with `openssl rand -hex 32`, store it in the vault, and let the vault place
it in the variable for the process that needs it.

```sh
curl -s http://127.0.0.1:8088/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -H "Authorization: Bearer $SILO_API_KEY" \
  -d '{"messages":[{"role":"user","content":"hello"}]}'
```

```python
import os
from openai import OpenAI

client = OpenAI(base_url="http://127.0.0.1:8088/v1", api_key=os.environ["SILO_API_KEY"])
reply = client.chat.completions.create(
    model="local",
    messages=[{"role": "user", "content": "hello"}],
)
print(reply.choices[0].message.content)
```

Streaming works the same way. These are the only routes: `/health`, `/v1/models`,
`/v1/chat/completions`, `/v1/completions`, `/v1/embeddings`. There is no web UI, no
`/v1/responses`, and no admin or metrics route.

## What the client must not do

The sandbox has no network. The client does. A chat UI that renders the answer is where a model
with nothing but text can still cause a connection:

- Do not render remote images or HTML from the completion. A markdown image is fetched by the UI,
  with whatever the model put in the URL, and nobody has to click it.
- Do not enable tool calling in the client. silo refuses tools unless `gateway.allow_tools` is
  set, and the program that then runs the calls is outside the sandbox.
- Treat the completion as untrusted text. The gateway's scanner withholds obvious shapes when
  `gateway.scanner` is `enforce`. It is a regex, and a capable model can write around it.

## When an answer is withheld

With `gateway.scanner = "enforce"`, an answer that matches a high-severity rule is not delivered.
The client receives HTTP 403 and one JSON error. That is also what a client that asked for a stream
receives:

```json
{"error": {"message": "Answer withheld by silo: it matched the rule pipe-to-shell (download piped straight into a shell). ...",
           "type": "silo_gateway", "code": "answer_withheld", "rules": ["pipe-to-shell"]}}
```

- The message names the rule and says that this is the setting of whoever runs the silo. It does
  not repeat the text that matched. That text is in the audit log, and `silo audit --content`
  prints it.
- The rules look for text that could act on a computer or a network, such as a download piped into
  a shell or an image that a chat program would fetch on its own. They do not look at topics.
- The status is 403 on purpose. Clients repeat a request that ends in a 5xx, and the OpenAI Python SDK
  does it twice by default. Every repeat would be a whole generation that ends the same way. To tell
  this refusal from the gateway's other 403s, check `error.code`.
- Asking again may produce a different answer that passes. Asking differently is more likely to.
- With `"monitor"`, the default, nothing is withheld. The answer is delivered and the match is
  recorded.

## A browser client

Requests that carry an `Origin` header are refused unless that exact origin is listed:

```toml
[gateway]
allowed_origins = ["http://localhost:3000"]
api_key_env = "SILO_API_KEY"
```

Any script running on a listed page can call the model. List only a client you trust, keep the API
key set, and keep its token in a vault. Keep that page from rendering remote images or HTML. The
gateway answers the CORS preflight itself and does not allow credentials in the CORS response. The
bearer token is still required.

A page served from another machine is a non-loopback client. Pointing `gateway.listen` at a
non-loopback address is refused until `api_key_env` is set, and the better arrangement on a server
is an SSH tunnel to `127.0.0.1:8088`, as [VPS.md](VPS.md) describes.
