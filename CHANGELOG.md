# Changelog

## Unreleased

- `authvora migrate` applies the core identity baseline on sqlite, postgres, and mysql. The feature registry lists v1 ids. Core is always on. Optional features record an empty baseline until their SQL ships.
- Signup, login, HTTP, and MCP behavior are not implemented. `autoMigrate` defaults to false.
