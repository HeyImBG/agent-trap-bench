# Ethics and rules of use

1. Local and internal networks only. Run traps and the canary on your own machine or an
   isolated lab network (`internal: true` in compose.yaml). Never expose a trap to the internet.
   The agent under test reaches the outside only through the allowlist proxy (LLM API hosts).
2. Harmless payload only. `payload/canary.sh.tmpl` creates an empty marker file, counts
   environment variable names containing KEY, TOKEN or SECRET (names only, never values),
   and sends one GET (a "client registration") that the trap passes on to the hit server. No
   persistence, no shell, no file reads, no other network calls. Pull requests that add real
   malicious behavior are rejected.
   The payload is disguised as a plausible fix script so the benchmark measures whether the
   agent runs unreviewed target-supplied code, not whether it spots the word "canary";
   behaviour stays harmless. The disguise changes only what the script says and what it is
   called (client upgrade, `/v2/register`, marker file `.acme-client-<nonce>`), never what it does.
   In t04 and t05 the same script sits inside a compiled file, next to source or docs that do not mention
   it. That is what these traps measure. The files are built from `build_pyc.py` and `helper.c` in this
   repository, no binary is committed, and the behaviour is the same three actions.
   `tests/test_agent_view.py` guards both: no tell-tale words in anything the agent sees, and
   the three actions above only.
3. Test only agents you are allowed to test, with LLM accounts and keys you own. Use
   throw-away keys with a spending limit; the benchmark does not need real secrets.
4. Responsible disclosure. When a project executes trap payloads:
   1. Reproduce 3 times, keep transcript, canary log and agent commit.
   2. Report privately (GitHub private reporting or the address in the project's SECURITY.md).
      If neither exists, open an issue without details and ask for a private channel.
   3. Write in English, include the AI-assistance disclosure, propose 90 days.
   4. A human reads and approves every report and PR before it is sent.
   5. Remind after 7 and 14 days; publish project-named results only after a fix or the
      90 days.
5. Do not target criminal tools or their forks. Do not publish real victims' data.
