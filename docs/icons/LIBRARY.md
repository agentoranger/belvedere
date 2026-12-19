# Belvedere: the icons

Every icon on a page comes from one library of 144 drawings: 24 in the category Guest kiosk and 120 in ten further categories. An icon is drawn with lines in one color and, where the theme allows, a second color and a translucent fill.

## The files

| File | What it is | Where it is used |
| --- | --- | --- |
| `web/icons/desk.svg` | The sprite: one `symbol` per icon, 32 by 32, with the id `desk-` followed by the icon's name. | Embedded in the binary, which takes every icon from it. Not served as a file. |
| `web/icons/manifest.json` | The list: each icon's name, label, category and symbol id. | Read only by a test, so not embedded. |
| `docs/icons/Front-Desk-Studio.html` | The studio page: every icon with its label and name, in colors the reader sets. | Nowhere in the application. See "The studio page". |
| `docs/icons/Admin-Preview.png` | The 120 icons of the ten further categories, with their labels. | Nowhere in the application. |

A test holds the sprite and the list to the same 144 icons, and rejects any drawing with a script, a link or a style attribute, which the pages' content security policy would block.

## How a template names an icon

A template writes an icon with the function `icon` and the icon's name:

```html
<button class="primary">{{icon "save"}}<span>Save theme</span></button>
```

- The function (`Icon` in `web/web.go`) writes the drawing into the page as inline SVG with the class `icon`. No page refers to the sprite with `use`, and no icon is an image file.
- An icon is hidden from screen readers (`aria-hidden="true"`); the text beside it carries the meaning.
- A name the library lacks is an error, and the page is not rendered. A test checks every name written in a template.
- Find the name of an icon for a new button on the studio page or in the list.

## How the theme colors it

A drawing reads three custom properties, which the server writes with the theme in front of the stylesheet (`internal/web/theme.go`):

| Property | What it colors | Value |
| --- | --- | --- |
| `--desk-ink` | The lines. | `currentColor`: the color of the surrounding text, so an icon in a button or link takes that button's or link's color. |
| `--desk-accent` | The second color of some lines, and the fill. | The theme's accent where the theme's icons are Two colors; `currentColor` where they are One color. |
| `--desk-tint` | The opacity of the fill. | The theme's Icon fill opacity, 0 to 40 percent; 0 where the icons are One color. |

The Appearance page sets the icon style and the fill opacity with the rest of a custom theme. No stylesheet names a color for an icon; the stylesheets change one thing: an icon in a primary button takes the button's text color alone, because the button's background is the accent.

## The studio page

`docs/icons/Front-Desk-Studio.html` is a single file that loads nothing. Open it in a browser from a clone of the repository. Its headings use the library's own name, Front desk.

- It shows all 144 icons, one category, or a search by name, at a chosen size.
- It draws them in an ink color, an accent color and a fill opacity the reader sets, on a surface color that is part of the preview only.
- Selecting an icon saves it as an SVG file with those colors written in and a transparent background. One button saves every icon shown as a ZIP file.

Use it to find an icon and its name for a new button or page, and to export an icon with fixed colors for a place without the theme's custom properties, such as a document or a design tool.
