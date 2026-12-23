// Zero-dependency ISO 32000-1 PDF Embedded File & /Filespec Attachment Auditor

const MAX_BYTES = 50 * 1024 * 1024;
const MAX_OBJECTS = 25000;
const RISKY_EXTENSIONS = new Set([
  '.exe', '.dll', '.bat', '.cmd', '.ps1', '.vbs', '.js', '.jse', '.wsf',
  '.hta', '.scr', '.msi', '.com', '.pif', '.jar', '.sh', '.app', '.dmg',
  '.docm', '.xlsm', '.pptm', '.lnk', '.iso'
]);

function parseObjects(bytes) {
  if (!(bytes instanceof Uint8Array)) throw new TypeError('Input must be Uint8Array');
  if (bytes.byteLength === 0 || bytes.byteLength > MAX_BYTES) {
    throw new RangeError(`PDF size must be 1..${MAX_BYTES} bytes`);
  }
  const head = Buffer.from(bytes.subarray(0, 1024)).toString('latin1');
  if (!head.includes('%PDF-')) throw new Error('Missing %PDF- header signature');

  const text = Buffer.from(bytes).toString('latin1');
  const objects = new Map();
  let pos = 0;
  let count = 0;
  while (pos < text.length && count < MAX_OBJECTS) {
    const endIdx = text.indexOf('endobj', pos);
    if (endIdx === -1) break;
    const chunk = text.slice(pos, endIdx);
    const hdr = /(\d+)\s+(\d+)\s+obj\b/.exec(chunk);
    if (hdr) {
      objects.set(Number(hdr[1]), chunk.slice(hdr.index + hdr[0].length).trim());
      count++;
    }
    pos = endIdx + 6;
  }
  return objects;
}

function decodePdfLiteralOrHex(raw) {
  if (!raw) return '';
  const t = raw.trim();
  if (t.startsWith('<') && t.endsWith('>')) {
    const hex = t.slice(1, -1).replace(/\s+/g, '');
    const buf = Buffer.from(hex.length % 2 ? hex + '0' : hex, 'hex');
    if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
      let s = '';
      for (let i = 2; i + 1 < buf.length; i += 2) {
        s += String.fromCharCode((buf[i] << 8) | buf[i + 1]);
      }
      return s;
    }
    return buf.toString('latin1');
  }
  if (t.startsWith('(') && t.endsWith(')')) {
    return t.slice(1, -1).replace(/\\([()\\])/g, '$1');
  }
  return t;
}

function extractStringField(body, key) {
  const idx = body.indexOf('/' + key);
  if (idx === -1) return null;
  const after = body.slice(idx + key.length + 1).trimStart();
  if (after.startsWith('(')) {
    let i = 1;
    let depth = 1;
    while (i < after.length && depth > 0) {
      if (after[i] === '\\') { i += 2; continue; }
      if (after[i] === '(') depth++;
      else if (after[i] === ')') depth--;
      i++;
    }
    return decodePdfLiteralOrHex(after.slice(0, i));
  }
  if (after.startsWith('<') && !after.startsWith('<<')) {
    const close = after.indexOf('>');
    if (close !== -1) return decodePdfLiteralOrHex(after.slice(0, close + 1));
  }
  return null;
}

function extractRef(body, key) {
  const idx = body.indexOf('/' + key);
  if (idx === -1) return null;
  const after = body.slice(idx + key.length + 1);
  const m = /^\s*(\d+)\s+\d+\s+R\b/.exec(after);
  return m ? Number(m[1]) : null;
}

function getExtension(name) {
  const clean = (name || '').trim().toLowerCase();
  const dot = clean.lastIndexOf('.');
  return dot > 0 ? clean.slice(dot) : '';
}

export function auditPdfAttachments(bytes) {
  const objects = parseObjects(bytes);
  const attachments = [];
  const findings = [];
  let hasNamesEmbeddedFilesTree = false;
  let hasPortfolioCollection = false;
  let fileAttachmentAnnotCount = 0;

  for (const [objNum, body] of objects.entries()) {
    if (/\/EmbeddedFiles\b/.test(body)) hasNamesEmbeddedFilesTree = true;
    if (/\/Type\s*\/Collection\b/.test(body) || /\/Collection\s*<</.test(body)) {
      hasPortfolioCollection = true;
    }
    if (/\/Subtype\s*\/FileAttachment\b/.test(body)) {
      fileAttachmentAnnotCount++;
    }

    const isFilespec = /\/Type\s*\/Filespec\b/.test(body) || (/\/EF\s*<</.test(body) && (/\/F\s*[<(]/.test(body) || /\/UF\s*[<(]/.test(body)));
    if (!isFilespec) continue;

    const uf = extractStringField(body, 'UF');
    const f = extractStringField(body, 'F');
    const filename = uf || f || 'unnamed';
    const desc = extractStringField(body, 'Desc') || null;
    const afRelMatch = /\/AFRelationship\s*\/([^\s/<>\[\]()%]+)/.exec(body);
    const afRelationship = afRelMatch ? afRelMatch[1] : null;

    let streamRef = null;
    const efIdx = body.indexOf('/EF');
    if (efIdx !== -1) {
      const efSlice = body.slice(efIdx, efIdx + 240);
      streamRef = extractRef(efSlice, 'UF') || extractRef(efSlice, 'F');
    }

    let declaredSize = null;
    let streamBytes = 0;
    let mimeSubtype = null;
    if (streamRef && objects.has(streamRef)) {
      const sBody = objects.get(streamRef);
      const sizeM = /\/Size\s+(\d+)\b/.exec(sBody);
      if (sizeM) declaredSize = Number(sizeM[1]);
      const lenM = /\/Length\s+(\d+)\b/.exec(sBody);
      if (lenM) streamBytes = Number(lenM[1]);
      const stM = /\/Subtype\s*\/([^\s/<>\[\]()%]+)/.exec(sBody);
      if (stM) mimeSubtype = stM[1].replace(/#2F/gi, '/');
    }

    const ext = getExtension(filename);
    const risks = [];
    if (RISKY_EXTENSIONS.has(ext)) {
      risks.push(`RISKY_EXECUTABLE_EXTENSION:${ext}`);
    }
    if (filename.includes('..') || filename.includes('/') || filename.includes('\\')) {
      risks.push('PATH_TRAVERSAL_FILENAME');
    }

    const item = {
      objectId: `${objNum} 0 R`,
      filename,
      extension: ext || null,
      description: desc,
      afRelationship,
      mimeSubtype,
      declaredSize,
      streamBytes,
      risks
    };
    attachments.push(item);
    for (const r of risks) {
      findings.push({ objectId: item.objectId, filename, code: r });
    }
  }

  return {
    totalObjectsScanned: objects.size,
    attachmentCount: attachments.length,
    fileAttachmentAnnotCount,
    hasNamesEmbeddedFilesTree,
    hasPortfolioCollection,
    totalStreamBytes: attachments.reduce((s, a) => s + a.streamBytes, 0),
    findings,
    attachments
  };
}
