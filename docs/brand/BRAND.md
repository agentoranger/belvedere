# Belvedere: the brand

**Belvedere.** Self-hosted guest management. *At your service.*

The logo is a penguin in a bow tie who tips a top hat, beside the name in lower case. The picture of the sign-in page is a golden bridge over a river at sunset, seen through an arch, under the logo and the line At your service. At its foot the river fades into the picture's ground.

## The files

| File | What it is | Where it is used |
| --- | --- | --- |
| `web/static/belvedere-logo-light.svg`, `belvedere-logo-dark.svg` | The logo: the penguin and the name, 378 by 100. | The head of the staff navigation, the page a kiosk shows when it needs attention, and the pages around the sign-in where the window has no room for the picture. The README shows it too, in the drawing that suits the reader's theme on GitHub. |
| `web/static/belvedere-mark-light.svg`, `belvedere-mark-dark.svg` | The mark: the penguin alone, 100 by 100. | The browser's icon of every page. |
| `web/static/bridge-panel.svg` | The picture: the bridge under the logo and the line, 640 by 840, on its own dark blue ground. | The right half of the sign-in page and of every page shown to someone who is not signed in. |
| `docs/brand/bridge-scene.svg` | The bridge alone, without logo or line. | Nowhere in the application: the source for another picture, should one be wanted. |
| `docs/brand/belvedere.png` | Both logos on their grounds, 1960 by 1280, made from the two logo files in a browser. | The picture for the repository's social preview, which takes no SVG and is set by hand in the repository's settings on GitHub. |
| `docs/brand/Pip-Studio.html` | The page an earlier drawing of the penguin was made with, which calls the penguin Pip. Open it locally. | Nowhere in the application. |

The SVG files under `web/static` are the ones the binary embeds and serves. They hold shapes only: no script, no font, no reference to another file. The name and the line are drawn as outlines.

The logo and the mark are the files as they were provided, with a line break at the end. The picture is the file as it was provided but for one thing: its ground, the first rectangle, reaches far past the drawing's edges. A browser lays a drawing in the middle of the box it is given and keeps its shape, so a page gives the picture a box of any shape and the room around the drawing is the picture's own blue, without the page naming a color. A new picture needs the same, or the half of the sign-in page it stands in shows the page's color around it. A test holds the file to it.

## Light and dark

The logo and the mark exist for a light ground and for a dark one. The dark drawing has a pale outline around the penguin and the name in a pale color; everything else is the same. The picture is one drawing for both: its ground is dark.

| Color | Value | Where |
| --- | --- | --- |
| Navy | `#0A1B2D` | The penguin's coat, eyes and button, and the hat's band. The name on a light ground is `#162D41`. |
| White | `#FDFDFD` | The penguin's front, and the outline on a dark ground. The name on a dark ground is `#F8F8F4`. |
| Orange | `#FF8317`, `#FC6514`, `#E94B0B` | The beak, the bow tie and the hat, and the bow tie's knot. |
| Night | `#10283C` | The ground of the picture. |
| The sign-in page, light | `#142B40`, `#15364F`, `#FFFFFF` | Its text, its button and its fields. `internal/web/theme.go` holds them. |
| The sign-in page, dark | `#F5F8FB`, `#B3D4ED`, `#19293A` | The same three on a dark ground. |

## How the pages use it

- The logo, the mark and the picture are shown as they were drawn. Nothing of an installation's theme is applied to them.
- A look that is held to light or to dark shows that drawing of the logo. A look that follows the device leaves the choice to the device.
- The picture bears the logo, so a page shows one or the other and never both.
- The pages around the sign-in are drawn in the application's own colors on every installation. They take the mode and the corners from the installation's look, and nothing else of it.
- The templates draw the logo and the mark through `web/templates/brand.html`, and no page has markup of its own for them.
- The page a guest uses carries the organization's logo, and none of the application's.
