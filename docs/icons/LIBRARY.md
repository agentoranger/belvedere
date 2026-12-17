# Belvedere: the icons

Every icon on a page comes from one library of 144 drawings: 24 in the category Guest kiosk, and 120 in ten further categories. An icon is drawn with lines in one color and, where the theme allows it, a second color and a translucent fill.

## The files

| File | What it is | Where it is used |
| --- | --- | --- |
| `web/icons/desk.svg` | The sprite: one `symbol` per icon, 32 by 32, whose id is `desk-` followed by the icon's name. | The binary embeds it, and the pages take every icon from it. It is not served as a file. |
| `web/icons/manifest.json` | The list: the name, label, category and symbol id of each icon. | Only a test reads it, so the binary does not embed it. |
| `docs/icons/Front-Desk-Studio.html` | The studio page: every icon with its label and name, in colors that the reader sets. | Nowhere in the application. See "The studio page" below. |
| `docs/icons/Admin-Preview.png` | A picture of the 120 icons of the ten further categories, with their labels. | Nowhere in the application. |

A test holds the sprite and the list to each other: both contain the same 144 icons, and no drawing contains a script, a link or a style attribute, which the pages' content security policy would block.

## How a template names an icon

A template writes an icon with the function `icon` and the icon's name:

```html
<button class="primary">{{icon "save"}}<span>Save theme</span></button>
```

- The function (`Icon` in `web/web.go`) writes the drawing into the page as inline SVG with the class `icon`. No page refers to the sprite with `use`, and no icon is an image file.
- An icon is hidden from screen readers (`aria-hidden="true"`). The text beside it carries the meaning.
- A name that the library lacks is an error, and the page that uses it is not rendered. A test checks every name that is written in a template.
- The name of an icon for a new button is found on the studio page or in the list.

## How the theme colors it

A drawing reads three custom properties, and the server writes them with the theme, in front of the stylesheet (`internal/web/theme.go`):

| Property | What it colors | Value |
| --- | --- | --- |
| `--desk-ink` | The lines. | `currentColor`: an icon has the color of the text around it, so an icon in a button or a link has that button's or link's color. |
| `--desk-accent` | The second color of some lines and of the fill. | The theme's accent where the theme's icons are Two colors, and `currentColor` where they are One color. |
| `--desk-tint` | The opacity of the fill. | The theme's Icon fill opacity, 0 to 40 percent, and 0 where the icons are One color. |

The Appearance page sets the icon style and the fill opacity with the rest of a custom theme. The stylesheets change one thing: an icon in a primary button is drawn in the button's text color alone, because the button's background is the accent. No stylesheet names a color for an icon.

## The studio page

`docs/icons/Front-Desk-Studio.html` is one file that loads nothing from anywhere. Open it in a browser from a clone of the repository. Its headings carry the library's own name, Front desk.

- It shows all 144 icons, or those of one category or of a search by name, at a chosen size.
- It draws them in an ink color, an accent color and a fill opacity that the reader sets, on a surface color that is part of the preview only.
- Selecting an icon saves it as an SVG file with those colors written into it and a transparent background. One button saves every icon shown as a ZIP file.

The page serves two purposes: finding the icon, and its name, for a new button or page, and exporting an icon with fixed colors for a place where the theme's custom properties do not exist, such as a document or a design tool.
