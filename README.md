# circleous blog

Source for https://blog.circleo.us. Built with [Astro](https://astro.build) on top of the
[Astro Cactus](https://github.com/chrismwilliams/astro-theme-cactus) theme (MIT, see `LICENSE`), edited with
[Sveltia CMS](https://sveltiacms.app), and deployed to GitHub Pages by `.github/workflows/deploy.yml` on every
push to `master`.

## Writing

### From a phone (or any browser)

1. Open https://blog.circleo.us/admin/ and choose **Sign In Using Access Token**.
2. The token is a GitHub [fine-grained personal access token](https://github.com/settings/personal-access-tokens/new)
   with access to **only** `circleous/circleous.github.io` and **Contents: Read and write**. It stays in that
   browser's storage, so you only paste it once per device. A desktop session that is already signed in can also
   use **Sign In with Mobile**, which shows a QR code that signs the phone in without retyping the token.
3. Add the page to the home screen to use it like an app.
4. **Save** commits straight to `master`; the site rebuilds and is live in a minute or two. Tick **Draft** to commit
   a post without publishing it.

Photos are converted to WebP (max 1600px wide) in the browser before upload, including iPhone HEIC photos.

### Locally

```sh
pnpm install
pnpm dev            # http://localhost:4321 — CMS at http://localhost:4321/admin/index.html
```

In Chrome, the CMS's **Work with Local Repository** button edits files in this folder directly (no GitHub
round-trip, nothing committed).

### Content layout

| What  | Where                         | URL                |
| ----- | ----------------------------- | ------------------ |
| Posts | `content/posts/<slug>/index.md`, images beside it | `/posts/<slug>/`   |
| Tags  | from each post's `tags`       | `/tags/<tag>/`     |
| About | `content/pages/about.md`      | `/about/`          |

The frontmatter schema lives in `src/content.config.ts`; the CMS fields in `public/admin/config.yml` mirror it, so
change both together.

## Theme

- Three themes — **Light**, **Sepia**, **Dark** — plus **Auto** (follows the OS). Readers switch them from the
  palette button in the header; Light and Dark also take one of six accent colours. Choices are kept in
  `localStorage`.
- Colour tokens: `src/styles/global.css`. Accent palette, default accent and code-block themes:
  `src/site.config.ts`.
- Fonts (self-hosted at build time via Astro's Fonts API, see `astro.config.ts`): Literata for reading, Inter for
  UI, JetBrains Mono for code.

## Commands

| Command        | Action                                                   |
| -------------- | -------------------------------------------------------- |
| `pnpm dev`     | Dev server at `localhost:4321`                           |
| `pnpm build`   | Build to `./dist/` and index it for search (Pagefind)    |
| `pnpm preview` | Serve `./dist/` (search only works here, not in `dev`)   |
| `pnpm check`   | `astro check` + Biome                                    |
