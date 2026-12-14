# Framework Patterns & Source Precedence

## Trust Order

When multiple sources exist in a repository, `discover` prioritizes metadata in this order:
1. **Source code route definitions** (`code`)
2. **OpenAPI 3.x / Swagger 2.0 specs** (`openapi`)
3. **Postman collections** (`postman`)
4. **HAR recordings & HTTP access logs** (`har`, `log`)

Secondary sources enrich missing `summary`, `owner`, parameters, and payload examples. Disagreements emit explicit mismatch flags:
- `in code but not in spec`
- `in spec but not in code`
- `auth mismatch (code: <x> vs spec: <y>)`
- `in postman but not in code` / `in code but not in postman`
- `observed in traffic but undocumented`

## Supported Route Patterns

- **Express / Fastify / Hono / Koa (JS/TS):** `app.get/post/put/patch/delete`, `router.route('/x').get(...)`, cross-file `app.use('/prefix', childRouter)` and `fastify.register(plugin, { prefix })`, `fastify.route({ method, url })`.
- **NestJS (TS):** `@Controller('prefix')` + `@Get/@Post/@Put/@Patch/@Delete`, `@UseGuards`, `@Roles`.
- **Next.js:** App Router `app/api/**/route.{ts,js,mjs}` exported HTTP method functions.
- **FastAPI / Starlette:** `@app.get/post/...`, `APIRouter(prefix=...)`, `include_router(router, prefix=...)`, `Depends(...)` auth clues, default `422` validation code.
- **Flask:** `@app.route(..., methods=[...])`, `@bp.get/post/...`, `Blueprint(..., url_prefix=...)`, `register_blueprint`.
- **Django / DRF:** `urls.py` `path`/`re_path` with `include(...)`, DRF `router.register(...)` CRUD routes.
- **Spring Boot (Java/Kotlin):** Class `@RequestMapping` + `@GetMapping`/`@PostMapping`/`@PutMapping`/`@PatchMapping`/`@DeleteMapping`, `@PreAuthorize`.
- **Go (Gin/Echo/Chi):** `r.Group('/v1')` + `v1.GET('/users/:id', ...)`.

## Path Normalization

- `:id`, `:id(\d+)`, `<int:id>`, `<id>`, `[id]`, `[...slug]`, `{{id}}`, `(?P<id>...)` -> `{id}`.
- Concrete numeric IDs, 24-hex ObjectIds, and UUIDs in HAR files / access logs -> `{id}`.
- Cross-source matching ignores parameter name differences (`/users/:userId` matches `/users/{id}`).

## When Manual Inspection Is Needed

If a project generates routes dynamically from config tables, reflection, or custom decorator factories, read those files directly and add/update entries in `inventory.json` before running `merge_csv.py` + `render.py`.
