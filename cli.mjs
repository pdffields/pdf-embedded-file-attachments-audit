#!/usr/bin/env node
import fs from 'node:fs';
import { auditPdfAttachments } from './src/audit.mjs';

const args = process.argv.slice(2);
const jsonFlag = args.includes('--json');
const strictFlag = args.includes('--strict');
const fileArg = args.find((a) => !a.startsWith('--'));

if (!fileArg || args.includes('--help') || args.includes('-h')) {
  console.log('Usage: node cli.mjs <file.pdf> [--json] [--strict]');
  console.log('Audits ISO 32000-1 PDF embedded file attachments (/Filespec, /EF, /EmbeddedFiles) and flags risky payloads.');
  process.exit(0);
}

const bytes = new Uint8Array(fs.readFileSync(fileArg));
const report = auditPdfAttachments(bytes);

if (jsonFlag) {
  console.log(JSON.stringify(report, null, 2));
} else {
  console.log(`Attachments: ${report.attachmentCount} | FileAttachment annots: ${report.fileAttachmentAnnotCount} | Portfolio: ${report.hasPortfolioCollection ? 'YES' : 'NO'} | Stream bytes: ${report.totalStreamBytes}`);
  for (const a of report.attachments) {
    console.log(`  [${a.objectId}] ${a.filename} (${a.mimeSubtype || 'unknown'}, ${a.streamBytes}B)${a.afRelationship ? ' AF=' + a.afRelationship : ''}${a.risks.length ? ' | RISKS=' + a.risks.join(',') : ''}`);
  }
}

if (strictFlag && report.findings.length > 0) {
  process.exit(2);
}
