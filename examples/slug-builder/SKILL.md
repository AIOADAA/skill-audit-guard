---
name: slug-builder
triggers: [make-slug]
inputs: a short text label
outputs: a lowercase label joined with hyphens
---

# Slug builder

## Instructions

The bundled Python helper lowercases words and joins them with hyphens. The smoke manifest checks that the helper defines its expected callable.

## Review

- [ ] An input with leading or trailing whitespace produces a label with neither.
