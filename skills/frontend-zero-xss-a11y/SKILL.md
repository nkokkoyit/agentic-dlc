---
name: frontend-zero-xss-a11y
description: Secure, CSP-compliant, accessible web frontend engineering aligned with vercel-labs/agent-skills web-design-guidelines. Use when editing HTML, CSS, JavaScript, DOM rendering, forms, or UI interactions.
compatibility: adlc>=3.3, agent-skills-spec>=1.0
metadata:
  role: frontend
  version: "1.0.0"
  source_ref: "https://github.com/vercel-labs/agent-skills"
  license: "MIT"
  risk_tier: "medium"
  triggers: "frontend,ui,ux,html,css,js,javascript,dom,a11y,accessibility,responsive,button,form,canvas,svg,web"
  path_globs: "src/web/**,**/*.html,**/*.css,**/*.js,**/*.tsx"
---

# Zero-XSS, CSP-Clean & Accessible Frontend Engineering

## Doer Guide
- **Zero `.innerHTML` / `outerHTML` / `insertAdjacentHTML`** with dynamic or API data: build DOM nodes safely via `document.createElement`, `textContent`, and `replaceChildren`.
- **Zero inline event handlers** (`onclick="..."`, `onload="..."`): attach all listeners programmatically via `addEventListener` and verify every referenced handler function is defined in scope (no `ReferenceError` during bootstrap).
- Use semantic HTML (`<button>`, `<nav>`, `<main>`, `<label for="...">`), visible focus rings, keyboard navigability, and WCAG AA contrast (>= 4.5:1 for normal text).
- Keep responsive layouts intact on desktop and mobile widths without horizontal overflow or clipped controls.

## Verifier Checklist
- Confirm zero `.innerHTML` assignments or inline `on*=` attributes in changed frontend files.
- Confirm every `addEventListener(..., fnName)` references an existing defined function and does not throw during initial page bootstrap.
- Confirm interactive controls have accessible labels, sensible empty/error states, and no broken `/favicon.ico` or asset 404s.
