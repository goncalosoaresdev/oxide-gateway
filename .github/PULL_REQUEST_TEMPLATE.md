## Summary

<!-- Describe what this PR changes and why. -->

## Type of Change

- [ ] Bug fix (non-breaking change that fixes an issue)
- [ ] New feature (non-breaking change that adds functionality)
- [ ] Performance optimization
- [ ] Breaking change (fix or feature that would cause existing behavior to change)
- [ ] Documentation / CI / tooling

## Verification

- [ ] `cargo fmt --check` passes
- [ ] `cargo clippy --all-targets -- -D warnings` passes
- [ ] Unit & integration tests (`docker build --target test .`) pass
- [ ] Container smoke test (`oxide-gateway --check-config`) passes

## Checklist

- [ ] Added or updated tests covering the change
- [ ] Updated `README.md` / `CHANGELOG.md` if behavior or configuration changed
- [ ] No secrets or `.env` files committed
