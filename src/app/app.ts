import { ChangeDetectionStrategy, Component, computed, signal } from '@angular/core';
import { BlobReader, Entry, ZipReader } from '@zip.js/zip.js';

interface FileValidationResult {
  name: string;
  extension: string;
  forbiddenExtension: boolean;
  encrypted: boolean;
  compressedSize: number;
  uncompressedSize: number;
  compressionRatio: number | null;
  suspiciousCompressionRatio: boolean;
}

interface ZipValidationReport {
  fileName: string;
  malformed: boolean;
  malformedReason?: string;
  totalEntries: number;
  totalFiles: number;
  totalDirectories: number;
  forbiddenFiles: string[];
  totalCompressedSize: number;
  totalUncompressedSize: number;
  overallCompressionRatio: number | null;
  encryptedEntries: number;
  passwordProtectionLikely: boolean;
  thresholdWarnings: string[];
  limitations: string[];
  files: FileValidationResult[];
}

const FORBIDDEN_EXTENSIONS = new Set(['.exe', '.js']);
const MAX_TOTAL_UNCOMPRESSED_SIZE_BYTES = 100 * 1024 * 1024;
const SUSPICIOUS_COMPRESSION_RATIO = 20;

@Component({
  selector: 'app-root',
  imports: [],
  templateUrl: './app.html',
  styleUrl: './app.css',
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class App {
  protected readonly selectedFile = signal<File | null>(null);
  protected readonly isProcessing = signal(false);
  protected readonly errorMessage = signal<string | null>(null);
  protected readonly report = signal<ZipValidationReport | null>(null);

  protected readonly reportJson = computed(() => {
    const report = this.report();
    return report ? JSON.stringify(report, null, 2) : '';
  });

  protected onFileSelected(event: Event): void {
    const input = event.target as HTMLInputElement;
    const file = input.files?.item(0) ?? null;

    this.selectedFile.set(file);
    this.errorMessage.set(null);
    this.report.set(null);
  }

  protected async processZip(): Promise<void> {
    const file = this.selectedFile();
    if (!file) {
      this.errorMessage.set('Please choose a .zip file first.');
      return;
    }

    this.isProcessing.set(true);
    this.errorMessage.set(null);
    this.report.set(null);

    const reader = new ZipReader(new BlobReader(file));

    try {
      const entries = await reader.getEntries();
      this.report.set(this.buildReport(file.name, entries));
    } catch (error: unknown) {
      const malformedReason = this.toErrorMessage(error);
      this.report.set({
        fileName: file.name,
        malformed: true,
        malformedReason,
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
      });
      this.errorMessage.set(`Failed to read ZIP: ${malformedReason}`);
    } finally {
      await reader.close().catch(() => undefined);
      this.isProcessing.set(false);
    }
  }

  private buildReport(fileName: string, entries: Entry[]): ZipValidationReport {
    const fileEntries = entries.filter((entry) => !entry.directory);
    const forbiddenFiles: string[] = [];
    const files: FileValidationResult[] = [];

    let totalCompressedSize = 0;
    let totalUncompressedSize = 0;
    let encryptedEntries = 0;

    for (const entry of fileEntries) {
      const extension = this.getExtension(entry.filename);
      const forbiddenExtension = FORBIDDEN_EXTENSIONS.has(extension);
      const compressedSize = entry.compressedSize;
      const uncompressedSize = entry.uncompressedSize;
      const compressionRatio = this.getCompressionRatio(uncompressedSize, compressedSize);
      const suspiciousCompressionRatio =
        compressionRatio !== null && compressionRatio >= SUSPICIOUS_COMPRESSION_RATIO;

      if (forbiddenExtension) {
        forbiddenFiles.push(entry.filename);
      }

      if (entry.encrypted) {
        encryptedEntries += 1;
      }

      totalCompressedSize += compressedSize;
      totalUncompressedSize += uncompressedSize;

      files.push({
        name: entry.filename,
        extension,
        forbiddenExtension,
        encrypted: entry.encrypted,
        compressedSize,
        uncompressedSize,
        compressionRatio,
        suspiciousCompressionRatio
      });
    }

    const thresholdWarnings: string[] = [];
    if (totalUncompressedSize > MAX_TOTAL_UNCOMPRESSED_SIZE_BYTES) {
      thresholdWarnings.push(
        `Total uncompressed size exceeds threshold (${MAX_TOTAL_UNCOMPRESSED_SIZE_BYTES.toLocaleString()} bytes).`
      );
    }

    const suspiciousFiles = files
      .filter((entry) => entry.suspiciousCompressionRatio)
      .map((entry) => entry.name);

    if (suspiciousFiles.length > 0) {
      thresholdWarnings.push(
        `Suspicious compression ratio (>= ${SUSPICIOUS_COMPRESSION_RATIO}) in ${suspiciousFiles.length} file(s).`
      );
    }

    const overallCompressionRatio = this.getCompressionRatio(totalUncompressedSize, totalCompressedSize);
    if (overallCompressionRatio !== null && overallCompressionRatio >= SUSPICIOUS_COMPRESSION_RATIO) {
      thresholdWarnings.push(
        `Overall compression ratio (${overallCompressionRatio.toFixed(2)}) is suspiciously high.`
      );
    }

    return {
      fileName,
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
  }

  private getExtension(filename: string): string {
    const normalized = filename.toLowerCase();
    const slashIndex = Math.max(normalized.lastIndexOf('/'), normalized.lastIndexOf('\\'));
    const basename = slashIndex >= 0 ? normalized.slice(slashIndex + 1) : normalized;
    const dotIndex = basename.lastIndexOf('.');
    return dotIndex > -1 ? basename.slice(dotIndex) : '';
  }

  private getCompressionRatio(uncompressedSize: number, compressedSize: number): number | null {
    if (compressedSize <= 0 || uncompressedSize <= 0) {
      return null;
    }

    return uncompressedSize / compressedSize;
  }

  private toErrorMessage(error: unknown): string {
    if (error instanceof Error && error.message) {
      return error.message;
    }

    return String(error);
  }
}
