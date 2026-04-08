# ZipJS Browser Validator (Angular)

Minimal Angular standalone app for testing ZIP metadata with `@zip.js/zip.js` in the browser.

## Features

- Upload a `.zip` file and process it client-side.
- Detect malformed ZIPs (read/parsing errors).
- List/count entries and files.
- Check forbidden file extensions (`.exe`, `.js`).
- Calculate total compressed/uncompressed size.
- Calculate per-file and overall compression ratio.
- Detect likely password protection using metadata encryption flags.
- Show threshold warnings for:
	- large total uncompressed size
	- suspicious compression ratios
- Output full structured JSON report.

## Run locally

```bash
npm install
npm start
```

Open [http://localhost:4200](http://localhost:4200).

## Notes / limitations

- Password-protection detection is metadata-based and may not be definitive.
- The app intentionally avoids content extraction to stay lightweight and safe.
- Compression-ratio checks are heuristic and may produce false positives.
