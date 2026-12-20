## What changed and why

Fixes #

## How it was tested

## Checklist

- [ ] `cargo fmt --check`
- [ ] `cargo clippy --all-targets -- -D warnings`
- [ ] `make test` (the unit, CLI and end to end tests pass)
- [ ] Tests only send UDP to 127.0.0.1 and the fake agent started inside the test, never to a real host
- [ ] CHANGELOG.md updated if users will notice the change
