# Accessibility Statement

PaySplit is a **backend API project**: a Go/PostgreSQL service with JSON
endpoints, Markdown documentation, and no first-party web frontend in
this repository. This statement describes what accessibility currently
means for each of those surfaces — and what it does not yet cover.

## Scope of this statement

| Surface | Status |
|---|---|
| **JSON API** (`/v1/…` endpoints, `docs/openapi.yaml`) | Machine-readable by design. Errors use a consistent envelope (`{"error":{"code":…,"message":…}}`), responses are structured JSON a client can render accessibly, and no information is conveyed by colour, image, or client-side script. Assistive-technology support ultimately depends on the client application consuming the API (see “Future frontend” below). |
| **Documentation** (this README, `docs/`, `SECURITY.md`, `CONTRIBUTING.md`) | Published as Markdown so it renders as semantic HTML on GitHub: headings, lists, tables with header cells, and fenced code blocks. We aim to write descriptive link text (not “click here”), avoid meaning-by-colour in prose, and keep examples copy-pasteable so they work with screen readers and keyboard navigation. |
| **Demonstration video** (release asset) | The narrated demo video has **no verified captions or transcript** at time of writing; this is a known accessibility limitation (see below). |
| **Future frontend** | No first-party frontend exists in this repository. Accessibility of any future web/mobile client — keyboard operability, focus management, screen-reader semantics, WCAG conformance — is out of scope until such a client exists, and must be assessed then, not assumed from this backend. |

## What we do not claim

- **No WCAG (or other standard) conformance claim.** Accessibility of the
  documentation and API contracts has been considered during writing,
  but has **not** been independently audited or certified against WCAG
  2.x AA or any other standard. Statements here describe intent and
  practice, not verified compliance.
- The demo video's narration is not a substitute for captions; viewers
  who need captions/transcripts should treat the written README and
  `docs/` as the accessible record of the same flows.

## Known limitations

- Demo video lacks verified captions/transcript.
- Some architecture material exists as long-form Markdown reports; while
  heading-structured, they have not been tested with specific
  assistive-technology/browser combinations.
- Diagrams, where present in docs, may lack text equivalents in places;
  the accompanying prose (see `docs/PSEUDOCODE.md`) is intended as the
  text alternative — please file an issue if you find a diagram without
  one.

## Feedback

If you encounter an accessibility barrier in the documentation or API
contracts, please open a GitHub issue describing the barrier, the
assistive technology/browser you used, and the page or endpoint involved
(see [`.github/ISSUE_TEMPLATE/bug_report.yml`](.github/ISSUE_TEMPLATE/bug_report.yml)).
Please do not include credentials, tokens, BVN/NIN, or customer
information in accessibility reports either.
