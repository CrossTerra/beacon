# Needs you screenshots

These captures use eight pending items from the Chromium fixture, with approve-all open and all rows collapsed.

| Viewport | Light | Dark |
| --- | --- | --- |
| 1280 × 800 | [Desktop light](review-screenshots/needs-you-1280x800-light.png) | [Desktop dark](review-screenshots/needs-you-1280x800-dark.png) |
| 390 × 844 | [Phone light](review-screenshots/needs-you-390x844-light.png) | [Phone dark](review-screenshots/needs-you-390x844-dark.png) |

To regenerate them, set `BEACON_TEST_SCREENSHOTS` to an existing output directory and run
`go test ./internal/review -run '^TestBrowserCompactNeedsYou$' -count=1`. Set `BEACON_TEST_CHROME` to
the Chromium executable if it is not on the default search path. The test also checks the fold at 1280 × 700.
