# pdf-embedded-file-attachments-audit

Zero-dependency Node.js CLI and ES module library for auditing ISO 32000-1 PDF embedded file attachments (`/Names /EmbeddedFiles`, `/Type /Filespec`, `/EF` streams, `/Subtype /FileAttachment` annotations, PDF Portfolios `/Collection`, and PDF/A-3 `/AFRelationship`). Automatically flags risky executable attachment extensions (`.exe`, `.ps1`, `.bat`, `.js`, `.vbs`, `.hta`, macro Office files) and path traversal filenames (`../`).

## Usage

```bash
node cli.mjs invoice.pdf
node cli.mjs invoice.pdf --json
node cli.mjs invoice.pdf --strict
```

With `--strict`, the CLI exits with status code `2` whenever risky executable extensions or path traversal filenames are present in embedded attachments.

## Run Tests

```bash
npm test
```

## Browser-Local PDF Inspection & Security Tools

Inspect PDF structure, strip dangerous scripts, or clean hidden metadata locally in browser RAM with zero server upload using [PDFFields PDF Metadata Editor](https://www.pdffields.com/pdf-metadata-editor) and [PDFFields Remove JavaScript from PDF](https://www.pdffields.com/remove-javascript-from-pdf).

## License

MIT
