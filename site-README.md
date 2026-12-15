# Landing page (`site/`)

`site/` is the approved K12Keyring landing page. It is not published. The owner decides the domain and launch later.

`site/index.html` keeps `<meta name="robots" content="noindex, nofollow">`. Leave that tag in place until the domain and marketing decision. An HTML comment next to it says the same. There is no `og:url`, `og:image`, or canonical URL yet, because those need the final domain.

The page copy, layout, and labels match the approved page. Illustrations and the favicon are separate files with relative paths. There is no JavaScript, no trackers, no CDN, and no web fonts. GitHub links stay absolute (`https://github.com/K12keyring/k12keyring`) so they still work when only `site/` is published.

Do not put notes inside `site/`. A static host serves every file in that folder, so this note stays beside it.

Preview from the repo root:

```bash
python3 -m http.server 8000 --directory site
```

Then open http://127.0.0.1:8000/.

When hosting is chosen, publish `site/` as a static folder. For Cloudflare Pages, set the build output directory to `site`, leave the build command blank, and set the root directory to `/`. `.gitignore` does not ignore `site/`. Do not rename the folder to `dist/`, because that name is ignored. The sample app and Compose do not serve `site/`.
