# Why bother?

Running a model on your own computer keeps your data with you. It also means opening a large file
from someone you have never met, with a program that has to parse it. This page lists what has
already gone wrong with that, and links each report.

None of it needs a model that wants anything. It takes a stranger's file, a bug in a parser, or
one setting.

## Model files that run code when they are opened

- **February 2024.** JFrog reported around 100 models on Hugging Face that carried real, harmful
  payloads. One opened a reverse shell to an outside address when the file was loaded. JFrog adds
  that many such uploads look like researchers testing, which does not make the file safer to
  open.
  [JFrog](https://jfrog.com/blog/data-scientists-targeted-by-malicious-hugging-face-ml-models-with-silent-backdoor/)
- **February 2025.** ReversingLabs found two more models on Hugging Face that the site's scanner
  had not flagged. The files were packed and broken in a way the scanner could not read, and the
  code at the start of them still ran. The payload was again a reverse shell. Hugging Face removed
  both within a day and changed its scanner.
  [ReversingLabs](https://www.reversinglabs.com/blog/rl-identifies-malware-ml-model-hosted-on-hugging-face)

Both used pickle, a file format that can carry code. `silo intake` refuses pickle formats and
anything else that carries code. It does not rely on a scanner's verdict. A reverse shell also
needs a network, and the box has none.

## A template inside the model file that runs code

- **May 2024.** CVE-2024-34359 in llama-cpp-python. A GGUF file carries a chat template in its
  metadata. The library rendered that template without a sandbox, so a model file could run code
  on the computer once it was loaded and used for a chat. It was fixed in version 0.2.72.
  [GitHub advisory](https://github.com/abetlen/llama-cpp-python/security/advisories/GHSA-56xg-wfcc-g829)

silo runs a different program, llama.cpp's own server. The lesson carries over: the template is
text from a stranger, and the loader acts on it. `silo intake` prints each file's template so that
you can read it, and records its hash. Whatever the template makes the loader do, it happens
inside the box.

## Bugs in the program that reads the file

- **February 2024.** Cisco Talos published a heap overflow in the code llama.cpp uses to read
  GGUF files (CVE-2024-21825). In its words: "A specially crafted .gguf file can lead to code
  execution." [Talos](https://talosintelligence.com/vulnerability_reports/TALOS-2024-1912)
- **March 2026.** A llama.cpp advisory (CVE-2026-27940) described a way around the fix for an
  earlier bug in the same reader (CVE-2025-53630). It affects llama.cpp's quantize, imatrix and
  gguf tools and control vectors, not the path that loads a model for chat. It is fixed in build
  b8146.
  [llama.cpp advisory](https://github.com/ggml-org/llama.cpp/security/advisories/GHSA-3p4r-fq3f-q74v)

A parser for a complicated binary format will have more of these. `silo intake` checks a GGUF
file's structure before the runtime sees it, and that will not catch everything. The box is for
the bug nobody has reported yet. Keep the runtime image current with `silo pull --update`
([reference](REFERENCE.md#commands)).

## "Local" servers that were not local

- **January 2026.** SentinelLABS and Censys counted about 175,000 Ollama servers that anyone on
  the internet could reach, in 130 countries. Ollama listens only on the local machine by default,
  and one setting changes that. Nearly half of those servers advertised tool calling.
  [SentinelLABS](https://www.sentinelone.com/labs/silent-brothers-ollama-hosts-form-anonymous-ai-network-beyond-platform-guardrails/),
  summarised by [SecurityWeek](https://www.securityweek.com/175000-exposed-ollama-hosts-could-enable-llm-abuse/)

silo's door listens on `127.0.0.1`. It refuses any other address until you set an API key. The
model's own socket is not on any network at all.

## What this adds up to

A model file is a program from a stranger in everything but name. You can read reports like these
and decide, for each download, whether it is safe to open. Or you can open it somewhere it cannot
do harm. silo is the second choice, and `silo probe` lets you check the box on your own computer.

silo does not make any of these bugs go away, and it has limits of its own. They are listed in
[THREAT_MODEL.md](THREAT_MODEL.md).
