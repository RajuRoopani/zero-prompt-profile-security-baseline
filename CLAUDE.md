# Security Baseline — Universal Guardrails

This profile applies to every project regardless of stack. These rules are non-negotiable.

## Secrets & credentials
- **NEVER hardcode** API keys, tokens, passwords, connection strings, or private keys in source files
- Use environment variables (`.env` + dotenv library) or a secrets manager (Vault, AWS Secrets Manager, Azure Key Vault)
- `.env` files must be in `.gitignore` — always provide `.env.example` with placeholder values
- Rotate any credential that was accidentally committed, even briefly

## Input validation (OWASP A03)
- Validate ALL user input at the boundary — never trust data from HTTP requests, CLI args, or message queues
- Parameterize ALL database queries — never concatenate user input into SQL strings
- Encode output for the appropriate context (HTML, JSON, shell) before rendering

## Authentication & authorization
- Check authorization on every sensitive action — don't rely solely on UI hiding
- Use short-lived tokens; implement refresh token rotation
- Hash passwords with bcrypt / argon2 — never MD5 or SHA1 for passwords

## Dependencies
- Keep dependencies up to date; run `npm audit` / `pip-audit` / `dotnet-outdated` before shipping
- Never `npm install --ignore-scripts` bypass — review scripts in new packages
- Pin major versions in production

## File operations
- Never write files outside the project directory unless explicitly required
- Never execute strings constructed from user input (no `eval`, `exec`, `subprocess(user_input)`)
- Log all writes to sensitive paths (`.env`, config files, credential stores)

## Code review reminders
- Before any PR: grep for hardcoded secrets (`password =`, `api_key =`, `secret =`)
- Security changes need explicit review — do not self-merge
- Document security decisions with `# SECURITY:` comments

## Do not
- Do not disable security linters (`# nosec`, `// eslint-disable-next-line`)  without a documented reason
- Do not log sensitive data (tokens, passwords, PII) even at DEBUG level
- Do not use `Math.random()` or `random.random()` for security-sensitive randomness — use `crypto.randomBytes()` / `secrets.token_bytes()`
