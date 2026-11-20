# Security Policy

Report vulnerabilities through the [GitHub security advisory](https://github.com/usamamuneerchaudhary/laravel-canary/security/advisories/new) form rather than a public issue.

Include the affected version, a minimal reproduction, and the relevant configuration with any secrets or real tokens removed.

Laravel Canary stores canary tokens encrypted and hashed, drops `Cookie` and `Authorization` headers before persistence, and never reads `.env` files from disk.
