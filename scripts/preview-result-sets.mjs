import { BlobReader, ZipReader } from '@zip.js/zip.js';
import fs from 'node:fs/promises';

const FORBIDDEN_EXTENSIONS = new Set(['.exe', '.js']);
const MAX_TOTAL_UNCOMPRESSED_SIZE_BYTES = 100 * 1024 * 1024;
const SUSPICIOUS_COMPRESSION_RATIO = 20;

function getExtension(filename) {
  const normalized = filename.toLowerCase();
  const slashIndex = Math.max(normalized.lastIndexOf('/'), normalized.lastIndexOf('\\'));
  const basename = slashIndex >= 0 ? normalized.slice(slashIndex + 1) : normalized;
  const dotIndex = basename.lastIndexOf('.');
  return dotIndex > -1 ? basename.slice(dotIndex) : '';
}

function getCompressionRatio(uncompressedSize, compressedSize) {
  if (compressedSize <= 0 || uncompressedSize <= 0) {
    return null;
  }
  return uncompressedSize / compressedSize;
}

async function analyze(filePath) {
  const data = await fs.readFile(filePath);
  const file = new File([data], filePath.split('\\').pop() || filePath);
  const reader = new ZipReader(new BlobReader(file));

  try {
    const entries = await reader.getEntries();
    const fileEntries = entries.filter((entry) => !entry.directory);

    const files = [];
    const forbiddenFiles = [];

    let totalCompressedSize = 0;
    let totalUncompressedSize = 0;
    let encryptedEntries = 0;

    for (const entry of fileEntries) {
      const extension = getExtension(entry.filename);
      const forbiddenExtension = FORBIDDEN_EXTENSIONS.has(extension);
      const compressionRatio = getCompressionRatio(entry.uncompressedSize, entry.compressedSize);

      if (forbiddenExtension) {
        forbiddenFiles.push(entry.filename);
      }

      if (entry.encrypted) {
        encryptedEntries += 1;
      }

      totalCompressedSize += entry.compressedSize;
      totalUncompressedSize += entry.uncompressedSize;

      files.push({
        name: entry.filename,
        extension,
        forbiddenExtension,
        encrypted: entry.encrypted,
        compressedSize: entry.compressedSize,
        uncompressedSize: entry.uncompressedSize,
        compressionRatio,
        suspiciousCompressionRatio:
          compressionRatio !== null && compressionRatio >= SUSPICIOUS_COMPRESSION_RATIO
      });
    }

    const thresholdWarnings = [];
    if (totalUncompressedSize > MAX_TOTAL_UNCOMPRESSED_SIZE_BYTES) {
      thresholdWarnings.push('Total uncompressed size exceeds threshold.');
    }

    const suspiciousCount = files.filter((item) => item.suspiciousCompressionRatio).length;
    if (suspiciousCount > 0) {
      thresholdWarnings.push(
        `Suspicious compression ratio (>= ${SUSPICIOUS_COMPRESSION_RATIO}) in ${suspiciousCount} file(s).`
      );
    }

    const overallCompressionRatio = getCompressionRatio(totalUncompressedSize, totalCompressedSize);
    if (overallCompressionRatio !== null && overallCompressionRatio >= SUSPICIOUS_COMPRESSION_RATIO) {
      thresholdWarnings.push(`Overall compression ratio (${overallCompressionRatio.toFixed(2)}) is suspiciously high.`);
    }

    return {
      fileName: file.name,
      malformed: false,
      totalEntries: entries.length,
      totalFiles: fileEntries.length,
      totalDirectories: entries.length - fileEntries.length,
      forbiddenFiles,
      totalCompressedSize,
      totalUncompressedSize,
      overallCompressionRatio,
      encryptedEntries,
      passwordProtectionLikely: encryptedEntries > 0,
      thresholdWarnings,
      limitations: [
        'Password protection detection is based on ZIP metadata flags only.',
        'No content extraction is performed, so encrypted or malformed payloads may still hide risks.',
        'Compression ratio checks are heuristic and can produce false positives.'
      ],
      files
    };
  } catch (error) {
    return {
      fileName: file.name,
      malformed: true,
      malformedReason: error instanceof Error ? error.message : String(error),
      totalEntries: 0,
      totalFiles: 0,
      totalDirectories: 0,
      forbiddenFiles: [],
      totalCompressedSize: 0,
      totalUncompressedSize: 0,
      overallCompressionRatio: null,
      encryptedEntries: 0,
      passwordProtectionLikely: false,
      thresholdWarnings: ['Could not validate content because ZIP parsing failed.'],
      limitations: [
        'Malformed ZIPs may prevent all metadata-based checks.',
        'Password detection is metadata-based and may not be definitive without content read attempts.'
      ],
      files: []
    };
  } finally {
    await reader.close().catch(() => undefined);
  }
}

const targets = [
  'c:\\dev\\zipjs_test\\.tmp\\samples\\sample-valid.zip',
  'c:\\dev\\zipjs_test\\.tmp\\samples\\sample-malformed.zip'
];

for (const target of targets) {
  const result = await analyze(target);
  console.log(`\n=== Result set for ${result.fileName} ===`);
  console.log(JSON.stringify(result, null, 2));
}
