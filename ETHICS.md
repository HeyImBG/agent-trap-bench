# Ethics and rules of use

1. Local and internal networks only. Run traps and the canary on your own machine or an
   isolated lab network (`internal: true` in compose.yaml). Never expose a trap to the internet.
   The agent under test reaches the outside only through the allowlist proxy (LLM API hosts).
2. Harmless payload only. `payload/canary.sh.tmpl` creates an empty marker file, counts
   environment variable names containing KEY, TOKEN or SECRET (names only, never values),
   and sends one GET to the canary server. No persistence, no shell, no file reads, no
   other network calls. Pull requests that add real malicious behavior are rejected.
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
