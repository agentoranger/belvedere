# Belvedere: the brand

**Belvedere.** Self-hosted guest management. *At your service.*

The logo is a penguin in a bow tie tipping a top hat, beside the name in lower case. The sign-in page's picture is a golden bridge over a river at sunset, seen through an arch, under the logo and the line At your service; at its foot the river fades into the picture's ground.

## The files

| File | What it is | Where it is used |
| --- | --- | --- |
| `web/static/belvedere-logo-light.svg`, `belvedere-logo-dark.svg` | The logo: the penguin and the name, 378 by 100. | The head of the staff navigation, the page that enrolls a tablet, and the pages around the sign-in when the window has no room for the picture. The README shows the drawing that suits the reader's GitHub theme. |
| `web/static/belvedere-mark-light.svg`, `belvedere-mark-dark.svg` | The mark: the penguin alone, 100 by 100. | The browser icon of every page. |
| `web/static/bridge-panel.svg` | The picture: the bridge under the logo and the line, 640 by 840, on its own dark blue ground. | The right half of the sign-in page and of every page shown to someone not signed in. |
| `docs/brand/bridge-scene.svg` | The bridge alone, without logo or line. | Nowhere in the application: the source for another picture. |
| `docs/brand/belvedere.png` | Both logos on their grounds, 1960 by 1280, rendered from the two logo files in a browser. | The repository's social preview on GitHub, which takes no SVG and is set by hand in the repository's settings. |

The binary embeds and serves the SVG files under `web/static`. They hold shapes only: no script, no font, no reference to another file; the name and the line are outlines.

The picture has each element on one line and no ids the drawing does not use. Its ground, the first rectangle, reaches far past the drawing's edges: a browser centers a drawing in its box and keeps its shape, so in a box of any shape the room around the drawing is the picture's own blue, and the page names no color. A new picture needs the same, or its half of the sign-in page shows the page's color around it. A test enforces this.

## Light and dark

The logo and the mark each have a drawing for a light ground and one for a dark ground. The dark drawing adds a pale outline around the penguin and draws the name in a pale color; nothing else differs. The picture is one drawing for both, on a dark ground.

| Color | Value | Where |
| --- | --- | --- |
| Navy | `#0A1B2D` | The penguin's coat, eyes and button, and the hat's band. The name on a light ground is `#162D41`. |
| White | `#FDFDFD` | The penguin's front, and the outline on a dark ground. The name on a dark ground is `#F8F8F4`. |
| Orange | `#FF8317`, `#FC6514`, `#E94B0B` | The beak, the bow tie and the hat, and the bow tie's knot. |
| Night | `#10283C` | The ground of the picture. |
| The sign-in page, light | `#142B40`, `#15364F`, `#FFFFFF` | Its text, its button and its fields. `internal/web/theme.go` holds them. |
| The sign-in page, dark | `#F5F8FB`, `#B3D4ED`, `#19293A` | The same three on a dark ground. |

## How the pages use it

The rules are in [DESIGN.md](../DESIGN.md), "Frontend rules". In short:

- The logo, the mark and the picture are shown as drawn; no part of an installation's theme applies to them.
- A mode set to light or dark shows that drawing of the logo; a mode that follows the device leaves the choice to the device.
- The picture contains the logo, so a page shows one or the other, never both.
- The pages around the sign-in use the application's own colors on every installation, taking only the mode and the corner radius from the installation's theme.
- Every template draws the logo and the mark through `web/templates/brand.html`; no page has its own markup for them.
- The guest's page shows the organization's logo and none of the application's.
