Material Symbols Outlined and Material Icons (Google), Apache License 2.0
(https://www.apache.org/licenses/LICENSE-2.0), downloaded from Google Fonts on 2026-11-23.

Served from the site so the Navigator never contacts fonts.googleapis.com or fonts.gstatic.com.
Two edits to the vendored build (redo them if the Navigator build is ever replaced):
- main-5KBGHSDR.js: removed the two Google Fonts <link> tags from component templates.
- index.html: loads fonts/material-symbols-outlined.css and fonts/material-icons.css in <head>.
  (Angular drops relative stylesheet links inside component templates, so they must live in index.html.)
