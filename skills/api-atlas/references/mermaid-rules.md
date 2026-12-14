# Mermaid Diagram Rules

Every Mermaid diagram produced by API Atlas must pass `validate_mermaid_blocks`:

1. **Quote all labels in flowcharts:** Always write `nodeId["GET /users/{id}"]`. Never leave `{id}`, `/`, `(`, or `)` outside double quotes because `{...}` parses as a diamond node in Mermaid.
2. **Sanitize node IDs:** Use `[A-Za-z0-9_]+` starting with an alphabetic character (`ep_GET_users_id`).
3. **Avoid duplicate entities in `erDiagram`:** Declare each entity block once and use alphanumeric uppercase names (`USERS`, `ORDERS`).
4. **Split large diagrams:** When distinct paths or endpoints exceed `--split-threshold` (default `18`) across multiple top-level resources, split `hierarchy.md`, `endpoint-map.md`, `dependencies.md`, and `resources.md` by top-level `resource` so diagrams remain legible.
5. **Distinguish inferred dependencies:** Render explicit dependencies with `-->|"requires"|` and heuristic/inferred dependencies with `-. "inferred" .->`.
