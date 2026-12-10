# Needs you screenshots

The **Needs you** captures show eight pending items with approve-all open. The **Incoming** captures show
example run and post outcomes. All rows are collapsed and all data comes from local Chromium fixtures.

| View | Viewport | Light | Dark |
| --- | --- | --- | --- |
| Needs you | 1280 × 800 | [Desktop light](review-screenshots/needs-you-1280x800-light.png) | [Desktop dark](review-screenshots/needs-you-1280x800-dark.png) |
| Needs you | 390 × 844 | [Phone light](review-screenshots/needs-you-390x844-light.png) | [Phone dark](review-screenshots/needs-you-390x844-dark.png) |
| Incoming | 1280 × 800 | [Desktop light](review-screenshots/incoming-1280x800-light.png) | [Desktop dark](review-screenshots/incoming-1280x800-dark.png) |
| Incoming | 390 × 844 | [Phone light](review-screenshots/incoming-390x844-light.png) | [Phone dark](review-screenshots/incoming-390x844-dark.png) |

To regenerate them, follow the [appearance test screenshot instructions](development.md#gates) and copy the
`needs-you-*.png` and `incoming-*.png` viewport captures from the output directory.

The desktop top bar is intentionally 44 px tall instead of 32 px so its controls have 44 × 44 px targets.
With the approve-all card showing, the existing checks still require at least five full **Needs you** rows
visible without scrolling at 1280 × 800 and 1280 × 700, and three at 390 × 844, in both themes.
