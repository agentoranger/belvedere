# Belvedere: the brand

**Belvedere.** Self-hosted guest management. *At your service.*

The logo is a penguin in a bow tie who raises a top hat, beside the name in lower case. The page the drawings were made with calls the penguin Pip.

## The files

| File | What it is | Where it is used |
| --- | --- | --- |
| `web/static/belvedere-logo-light.svg`, `belvedere-logo-dark.svg` | The logo: the penguin and the name, 378 by 100. | The head of the staff navigation, the pages around the sign-in, and the page a kiosk shows when it needs attention. The README shows it too, in the drawing that suits the reader's theme on GitHub. |
| `web/static/belvedere-mark-light.svg`, `belvedere-mark-dark.svg` | The mark: the penguin alone, 100 by 100. | The browser's icon of every page, and the colored half of the sign-in page. |
| `docs/brand/belvedere.png` | Both logos on their grounds, 1960 by 1280. | The picture for the repository's social preview, which takes no SVG and is set by hand in the repository's settings on GitHub. |
| `docs/brand/Pip-Studio.html` | The page the drawings were made with. Open it locally. | Nowhere in the application. |

The four SVG files are the ones the binary embeds and serves. They are the files as they were provided, with a line break at the end, and they hold paths only: no script, no font, no reference to another file. The name is drawn as outlines.

## Light and dark

Each drawing exists for a light ground and for a dark one. The dark drawing has a pale outline around the penguin and the name in a pale color; everything else is the same.

| Color | Value | Where |
| --- | --- | --- |
| Navy | `#142B40` | The penguin's coat, eyes and button. The name on a light ground is `#162D41`. |
| Cream | `#FFFEF9` | The penguin's front. The name on a dark ground is `#F8F8F4`. |
| Pale blue | `#91B4C8` | The outline, on a dark ground. |
| Orange | `#FF812F`, `#FF7446`, `#D4461A`, `#FC652D` | The beak, the bow tie with its shadow, and the hat. |

## How the pages use it

- The logo and the mark are shown as they were drawn. Nothing of an installation's theme is applied to them.
- A look that is held to light or to dark shows that drawing. A look that follows the device leaves the choice to the device.
- On a ground whose color the theme decides, the mark stands and not the logo: the penguin reads on any color, and the name's letters are drawn for one.
- The templates draw both through `web/templates/brand.html`, and no page has markup of its own for them.
- The page a guest uses carries the organization's logo, and none of the application's.
