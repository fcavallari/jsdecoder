function copyJsonValue(value, label) {
  let serialized;
  try {
    serialized = JSON.stringify(value);
  } catch {
    throw new TypeError(`${label} must be JSON-serializable`);
  }
  if (serialized === undefined) {
    throw new TypeError(`${label} must be JSON-serializable`);
  }
  return JSON.parse(serialized);
}

export function createReport(source, metadata = {}) {
  if (typeof source !== 'string') {
    throw new TypeError('source must be a string');
  }
  const sourceBytes = Buffer.byteLength(source, 'utf8');
  if (sourceBytes > 2 * 1024 * 1024) {
    throw new RangeError('source exceeds the 2 MiB limit');
  }

  return {
    version: 1,
    sourceBytes,
    metadata: copyJsonValue(metadata, 'metadata'),
    findings: []
  };
}

export function addFinding(report, finding) {
  if (!report || !Array.isArray(report.findings)) {
    throw new TypeError('report must be created by createReport');
  }
  report.findings.push(copyJsonValue(finding, 'finding'));
  return report;
}
