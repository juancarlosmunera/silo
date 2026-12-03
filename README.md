# silo

Run any GGUF model on your own computer without having to trust where it came from. silo puts the
model in a box that cannot reach the internet, your files, or other programs. You talk to it
through one door, and silo keeps a record of what goes through that door.

[![ci](https://github.com/juancarlosmunera/silo/actions/workflows/ci.yml/badge.svg)](https://github.com/juancarlosmunera/silo/actions/workflows/ci.yml)
[![sandbox](https://github.com/juancarlosmunera/silo/actions/workflows/sandbox.yml/badge.svg)](https://github.com/juancarlosmunera/silo/actions/workflows/sandbox.yml)

A model file is a large download from someone you have never met, and the program that loads it
is complicated. silo assumes that file, and that program, might try to do something you did not
ask for. The model can still answer. It cannot open a connection, read your keys, or start another
program. None of this is hypothetical. [docs/WHY.md](docs/WHY.md) lists model files that ran
code when they were opened, and bugs in the programs that load them.

This is early software. It has been tried on Fedora with Podman, running llama.cpp. It lowers
risk. It is not a guarantee. The exact versions, and what has not been tried, are in the
[reference](docs/REFERENCE.md).

## What silo is not

silo is not an AI-safety project, and it is not a rule about what you may run. It is a tool you
run on your own computer, for your own reasons.

- **Not a filter.** silo has no opinion about which model you run, what you ask it, or what it
  answers. It does look for text that tries to borrow your network or your hands, such as a
  download piped into a shell, or a picture link that a chat program would fetch on its own. It
  does not look at topics. Unless you choose otherwise, it only writes those down.
- **Not a service.** There is no account, no telemetry and no update check. Four commands reach
  outside your computer, and each one is something you ask for. `silo setup` downloads the two
  container images if they are not here yet, and `silo pull` downloads them whether or not they
  are. `silo doctor --sealed` and `silo probe --baseline` try to reach public addresses, to show
  whether they can.
- **Not a diary.** The record holds sizes, hashes and alerts. What you typed is written down only
  if you turn that on. So is the full answer. An alert keeps the piece of the answer that set it
  off, up to 200 characters. The record stays on your disk.
- **Not a lock on the model.** The weights are yours. silo protects your computer from the model
  file. It does not protect the model from you.
- **Not a sandbox for agents.** If you let the model call tools, the program that carries out
  those calls runs outside the box. Tool calling stays off unless you turn it on.

## What you are setting up

```
you  -->  silo, on your computer  -->  the model, in a closed box
```

Your chat program talks to silo at `http://127.0.0.1:8088/v1`. silo talks to the model. The model
has no way to talk to anything else.

There is no web page. silo is a program you start in a terminal. A browser that opens that address
gets a short machine-readable reply, not a chat window. How to point a chat program at it is
[docs/CLIENTS.md](docs/CLIENTS.md).

## Why a normal container is not enough

A normal container can still use the internet. A model only produces text, so the internet has to
be reached in one of three ways:

1. **Someone gives it a tool.** A chat app or a setting lets the model run commands, fetch pages,
   or call other services. silo refuses that unless you turn it on yourself.
2. **The model file breaks the program that loads it.** silo checks the files first, and the
   program runs with no network, no extra permissions, and nowhere to save a new program.
3. **The answer talks you into doing it.** "Run this command", or a picture link your chat app
   fetches on its own. silo can spot the obvious cases and write them down. It cannot stop you
   from following an instruction you trust.

The first two are what the box is for. The third is up to you and to the program you use to read
the answers. The measurements and the list of controls are in the
[reference](docs/REFERENCE.md).

## What you need

- A Linux computer. silo is developed on Fedora. It does not run on macOS or Windows.
- [Podman](https://podman.io), which runs the box. Docker is not supported.
- Python 3.11 or newer. silo does not install other Python packages.
- A model file in GGUF format, and enough memory to hold it. The model runs on the CPU.

`silo doctor` tells you what this computer is missing.

## Install

```sh
git clone https://github.com/juancarlosmunera/silo.git
cd silo
python3 -m venv .venv && . .venv/bin/activate
pip install .
silo --version
```

If you would rather not install it, `bin/silo` runs from the checkout. Use that name wherever
these steps say `silo`.

Use the `silo` command. Do not start it as `python3 -m silo`. The reason is in the
[reference](docs/REFERENCE.md#requirements).

## Try it

**1. Get a small model.** This one is about 145 MB, small enough to try the whole path.

```sh
mkdir -p ~/models/smollm2
curl -L -o ~/models/smollm2/SmolLM2-135M-Instruct-Q8_0.gguf \
  https://huggingface.co/bartowski/SmolLM2-135M-Instruct-GGUF/resolve/main/SmolLM2-135M-Instruct-Q8_0.gguf
```

Keep each model in its own folder. That folder should hold model files and nothing else.

**2. Set it up.**

```sh
silo setup ~/models/smollm2/SmolLM2-135M-Instruct-Q8_0.gguf
```

This does five things, in order, and stops at the first one that fails:

1. It writes `~/.config/silo/silo.toml`, pointing at the model. It never changes a config that is
   already there, and silo never reads a config sitting next to the model.
2. It checks this computer. Anything that would stop silo is shown with what to do about it.
   Suggestions to make it stricter are listed in one line, for later.
3. It downloads the two container images silo runs, if they are not here yet.
4. It records a fingerprint of each file in the model folder. `silo up` checks the folder against
   it before every start.
5. It tries to break out of the box, the way a hostile model file would, and says in plain words
   what held.

If a step fails, fix what it shows and run the same command again. The setup leaves the model
stopped. If a probe failed, `silo up` will not start. If the computer or the settings change later,
`silo up` and `silo doctor` tell you to run `silo probe` again. The same steps one at a time are `silo doctor`, `silo pull`, `silo intake` and
`silo probe` ([reference](docs/REFERENCE.md#commands)). Once this works,
[examples/silo.strict.toml](examples/silo.strict.toml) is the stricter starting point.

**3. Start it.**

```sh
silo up
```

When it is ready it prints `gateway on http://127.0.0.1:8088/v1`. Leave that terminal open.
Ctrl-C stops everything.

**4. Ask it something.**

```sh
curl -s http://127.0.0.1:8088/v1/chat/completions -H 'Content-Type: application/json' \
  -d '{"messages":[{"role":"user","content":"hello"}]}'
```

A chat program uses the same address. The model name can be anything. With the default config
there is no password. If you later set one, keep the token in a vault. The config only names the
variable that holds it. [docs/CLIENTS.md](docs/CLIENTS.md) has the details, including what a chat
app must not do with the answer.

## Day to day

| Command | What it does |
|---|---|
| `silo up` | Start the model and the door you talk to. |
| `silo down` | Stop them, and check that nothing is left running. |
| `silo status` | Say whether the box is running. |
| `silo logs` | Show the model's log, with odd characters made safe to print. |
| `silo audit` | Show alerts. Your prompts stay out of this view unless you ask with `--content`. |
| `silo doctor` | Check the computer and the config again. |
| `silo evidence` | Show what was tested, under which conditions, and what happened since. For a reviewer. |

Every command, including the ones that print a firewall rule or a syscall profile, is in the
[reference](docs/REFERENCE.md#commands).

## Make it stricter

The first run is meant to be easy. When a model answers the way you expect:

1. Copy `examples/silo.strict.toml` over your config, and point it at your model again.
2. That file stops the model on the first forbidden action, holds back suspicious answers, limits
   how much CPU it can use, and requires an API key. The key stays in a vault.
3. Run `silo doctor`. It lists anything still loose.
4. For a machine you do not want the model to share at all, put silo on
   [a server that holds nothing else](docs/VPS.md) or in
   [a virtual machine with no network](docs/LOCAL_VM.md).
   [gVisor](docs/GVISOR.md) is the lighter version of that idea, on the computer you already use.

The settings behind those steps are in the [reference](docs/REFERENCE.md#tightening-it-further).

## What silo does not stop

- **A bug in the operating system.** The box shares the computer's kernel. A second computer, a
  virtual machine, or gVisor is how you put something else in between.
- **An answer that persuades a person.** silo can catch obvious "run this" text. A careful model
  can write around that. Read the answer as untrusted text.
- **Your chat program.** If it loads pictures from the internet, runs HTML, or carries out tool
  calls, that program is outside the box. Leave those off.
- **Other programs on the same computer.** They can talk to the door on `127.0.0.1` unless you set
  an API key.
- **A graphics card.** Handing the model a GPU gives it a much larger driver. That path has been
  tried on one Intel GPU. NVIDIA and AMD have not been tried. For a model you do not trust, leave
  the GPU off.

The full list is [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Where the detail is

| | |
|---|---|
| [docs/WHY.md](docs/WHY.md) | What has already gone wrong with model files, loaders and local servers. |
| [docs/REFERENCE.md](docs/REFERENCE.md) | Controls, probe results, every setting, the gateway, the code map. |
| [docs/CLIENTS.md](docs/CLIENTS.md) | Point a chat program at silo. |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | What silo assumes, and what is still left. |
| [docs/VPS.md](docs/VPS.md) | A rented server that holds nothing else and cannot call out. |
| [docs/LOCAL_VM.md](docs/LOCAL_VM.md) | The same idea as a virtual machine on your own computer. |
| [docs/GVISOR.md](docs/GVISOR.md) | A second kernel without a virtual machine. |
| [host/](host/README.md) | Firewall and kernel settings that need an administrator. |
| [SECURITY.md](SECURITY.md) | How to report a way out. |

## Security

If you find a way out of the box or past the door, please do not post the details in a public
issue. Open an issue that says you have a security report, without the specifics, so that a
private channel can be arranged. See [SECURITY.md](SECURITY.md).

What the documentation already lists as a limit, such as operating-system bugs in general or text
that persuades a person, is known. Concrete improvements for those are welcome as normal issues.

## License

MIT. See [LICENSE](LICENSE).
