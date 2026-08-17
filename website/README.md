# genaidetect website

Static one-page marketing site for the future genaidetect Cloud API. It uses only vanilla HTML, CSS, and JavaScript: no build step and no framework dependencies.

## Preview locally

From this directory:

```bash
python -m http.server 8000
```

Open <http://localhost:8000> in a browser.

## Waitlist form

The waitlist form currently validates email addresses in `main.js` and shows a local success state. It stores nothing and sends nothing server-side.

To connect a real backend, replace the success branch in the form submit handler with a `fetch()` call to your endpoint, such as Formspree, a serverless function, or your own API. Keep the current inline success/error messaging for accessibility.

## Deploy

Because the site is pure static files, deploy the `website/` directory to any static host:

- Netlify: drag-and-drop the folder or connect the repository and set publish directory to `website`.
- Vercel: import the repository and set output/static directory to `website` with no build command.
- GitHub Pages: publish the `website` directory from the repository or copy these files to the configured Pages branch/folder.
