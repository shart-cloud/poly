/**
 * Minimal Source Map v3 decoder: enough to map a (line, col) in the CommonJS output of
 * `ts.transpileModule` back to the user's TypeScript, so runtime errors point at the
 * editor line the author actually wrote.
 */

const BASE64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64_INDEX = new Map<string, number>([...BASE64].map((ch, i) => [ch, i]));

/** One decoded segment: generated column -> original line/column (all 0-based). */
interface Segment {
  readonly genCol: number;
  readonly srcLine: number;
  readonly srcCol: number;
}

function decodeVlq(segment: string): number[] {
  const values: number[] = [];
  let shift = 0;
  let acc = 0;
  for (const ch of segment) {
    const digit = BASE64_INDEX.get(ch);
    if (digit === undefined) {
      throw new Error(`invalid base64 VLQ digit ${JSON.stringify(ch)}`);
    }
    acc += (digit & 31) << shift;
    if (digit & 32) {
      shift += 5;
      continue;
    }
    const negative = (acc & 1) === 1;
    const magnitude = acc >>> 1;
    values.push(negative ? -magnitude : magnitude);
    shift = 0;
    acc = 0;
  }
  return values;
}

export class SourceMapLookup {
  readonly #lines: Segment[][];

  constructor(mappings: string) {
    this.#lines = [];
    let srcLine = 0;
    let srcCol = 0;
    for (const lineText of mappings.split(";")) {
      const segments: Segment[] = [];
      let genCol = 0;
      for (const raw of lineText.split(",")) {
        if (raw === "") {
          continue;
        }
        const fields = decodeVlq(raw);
        genCol += fields[0] ?? 0;
        if (fields.length >= 4) {
          srcLine += fields[2] ?? 0;
          srcCol += fields[3] ?? 0;
          segments.push({ genCol, srcLine, srcCol });
        }
      }
      this.#lines.push(segments);
    }
  }

  static fromJson(sourceMapText: string): SourceMapLookup {
    const parsed = JSON.parse(sourceMapText) as { mappings?: unknown };
    return new SourceMapLookup(typeof parsed.mappings === "string" ? parsed.mappings : "");
  }

  /**
   * Maps a 1-based generated position to a 1-based original position. Falls back to the
   * nearest mapped segment on the same line, then to the closest earlier mapped line.
   */
  original(line: number, col: number): { line: number; col: number } | undefined {
    for (let lineIdx = line - 1; lineIdx >= 0; lineIdx -= 1) {
      const segments = this.#lines[lineIdx];
      if (segments === undefined || segments.length === 0) {
        continue;
      }
      let best: Segment | undefined;
      for (const seg of segments) {
        if (lineIdx !== line - 1 || seg.genCol <= col - 1) {
          best = seg;
        }
      }
      best ??= segments[0];
      if (best !== undefined) {
        return { line: best.srcLine + 1, col: best.srcCol + 1 };
      }
    }
    return undefined;
  }
}
