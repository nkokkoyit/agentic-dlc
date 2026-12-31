## Summary

<!-- Describe what this PR changes and why. -->

## Type of Change

- [ ] Bug fix
- [ ] New feature / 0-token gate
- [ ] Security hardening
- [ ] Skill / Runner addition
- [ ] Documentation / Simulator update

## Verification Checklist

- [ ] `ruff check app runners tests scripts` passes with 0 errors
- [ ] `bandit -r app runners -ll` passes with 0 Medium/High findings
- [ ] `ADLC_LAZY_INIT=1 pytest ...` passes
- [ ] No real secrets, `.env` files, or private endpoints were introduced
