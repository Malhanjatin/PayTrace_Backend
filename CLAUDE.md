# PayTrace backend

Read SECURITY.md before changing code. Never weaken a rule or a security test
without asking me.

Read README.md for setup and checks, ARCHITECTURE.md for how the parts work together, and
DECISIONS.md before changing structure or login.
Never put a real password, key or token in a file that git tracks. Never use `--no-verify`, and use
`gitleaks:allow` only for made-up values.
Give every file, class and function a comment that says what it does, and update it with the code.
Run the backend-guardian agent (`.claude/agents/backend-guardian.md`) after changes to login, data
access, mappings, jobs, AI, outside calls, settings or dependencies, and before every merge.
