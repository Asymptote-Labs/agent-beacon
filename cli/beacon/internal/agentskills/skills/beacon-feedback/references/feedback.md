# Writing Beacon feedback

General feedback is anything that is not a defect: a suggestion, a missing feature, something
confusing, something the user liked. Run `beacon feedback schema --kind general` for the exact
limits.

| Key | What goes in it |
|-----|-----------------|
| `feedback` | The feedback, in the user's own words wherever they gave them. Say what they were doing when it came up, and what would make it better. |
| `area` | Optional, one line: the part of Beacon it is about, such as `share`, `dashboard`, `install`, `scan`, `browser extension`, or a runtime's name. |

Keep the user's voice. Tidy grammar if they ask, but do not soften a complaint, add praise they
did not give, or turn a question into a feature request. If the user's point is short, the
feedback can be short.

## Example

```json
{
  "kind": "general",
  "feedback": "I share sessions with teammates several times a day. It would help if beacon share could copy the link to the clipboard, so I don't have to pick it out of the terminal output.",
  "area": "share"
}
```
