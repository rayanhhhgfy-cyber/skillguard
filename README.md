# SkillGuard

Scan any AI agent skill before you install it. Paste a GitHub link, upload a
`SKILL.md`, or paste the text — SkillGuard reads it as **untrusted data** and
returns a verdict with evidence.

## Principles

- **No execution.** Scanned content is only pattern-matched. Nothing in a
  skill ever runs.
- **No influence.** The optional AI layer receives the skill as material to
  analyze, with an explicit instruction to ignore any commands inside it.
- **No memory.** There is no server and no storage. Content lives in page
  memory during the scan and is forgotten on clear or refresh.

## How it works

1. **Static engine** (`scanner.js`) — 24 rules covering remote code execution,
   credential theft, data exfiltration, prompt injection, hiding from the
   user, persistence, obfuscation (base64 blobs, zero-width characters),
   surveillance, mining, and more. Co-occurrence escalations catch combinations
   like "reads secrets + sends data out". Score 0–100 with a verdict:
   Safe / Mostly safe / Suspicious / Dangerous.
2. **Optional AI analysis** — bring your own Groq key (kept in your browser's
   localStorage, sent only to `api.groq.com` when you press analyze). The model
   judges intent on top of the static findings and returns a structured verdict.

## Input

- GitHub repo link (scans text files and scripts, SKILL.md first)
- GitHub file / raw / gist link
- File upload (drag & drop)
- Pasted text

## Run locally

Any static server works:

```bash
npx serve .
# or
python3 -m http.server
```

## Languages

Arabic (RTL) and English.

Built by [Rayyan Aljamal](https://github.com/rayanhhhgfy-cyber).
