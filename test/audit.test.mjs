import test from 'node:test';
import assert from 'node:assert/strict';
import { auditPdfAttachments } from '../src/audit.mjs';

function makePdf(objs) {
  return new Uint8Array(Buffer.from('%PDF-1.7\n' + objs + '\n%%EOF\n', 'latin1'));
}

test('detects benign ZUGFeRD XML attachment with AFRelationship cleanly', () => {
  const pdf = makePdf(`
1 0 obj
<< /Type /Catalog /Names << /EmbeddedFiles 2 0 R >> >>
endobj
3 0 obj
<< /Type /Filespec /F (factur-x.xml) /UF (factur-x.xml) /AFRelationship /Alternative /EF << /F 4 0 R >> /Desc (Invoice XML) >>
endobj
4 0 obj
<< /Type /EmbeddedFile /Subtype /text#2Fxml /Length 128 /Params << /Size 128 >> >>
stream
<invoice/>
endstream
endobj
`);
  const res = auditPdfAttachments(pdf);
  assert.equal(res.attachmentCount, 1);
  assert.equal(res.hasNamesEmbeddedFilesTree, true);
  assert.equal(res.findings.length, 0);
  assert.equal(res.attachments[0].filename, 'factur-x.xml');
  assert.equal(res.attachments[0].mimeSubtype, 'text/xml');
  assert.equal(res.attachments[0].afRelationship, 'Alternative');
  assert.equal(res.attachments[0].streamBytes, 128);
});

test('flags risky executable extension and path traversal filename', () => {
  const pdf = makePdf(`
5 0 obj
<< /Type /Annot /Subtype /FileAttachment /FS 6 0 R >>
endobj
6 0 obj
<< /Type /Filespec /UF (../../payload.ps1) /EF << /UF 7 0 R >> >>
endobj
7 0 obj
<< /Type /EmbeddedFile /Length 64 >>
stream
Write-Host hi
endstream
endobj
`);
  const res = auditPdfAttachments(pdf);
  assert.equal(res.attachmentCount, 1);
  assert.equal(res.fileAttachmentAnnotCount, 1);
  const codes = res.findings.map((f) => f.code);
  assert.ok(codes.includes('RISKY_EXECUTABLE_EXTENSION:.ps1'));
  assert.ok(codes.includes('PATH_TRAVERSAL_FILENAME'));
});

test('rejects invalid non-PDF bytes', () => {
  assert.throws(() => auditPdfAttachments(new Uint8Array([1, 2, 3])), /%PDF-/);
});
