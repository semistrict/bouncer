import { encode } from "uqr";

/** Quiet zone the QR spec requires around the symbol, in modules. */
export const QR_QUIET_ZONE = 4;

/** Standard QR modules for `text` (true = dark), including the quiet zone. */
export function encodeQrModules(text: string): boolean[][] {
  return encode(text, { ecc: "M", border: QR_QUIET_ZONE }).data;
}

/** One SVG path covering every dark module, drawn as horizontal runs in a 1-unit grid. */
export function qrModulesToPath(modules: boolean[][]): string {
  let d = "";
  modules.forEach((row, y) => {
    let x = 0;
    while (x < row.length) {
      if (!row[x]) {
        x++;
        continue;
      }
      const start = x;
      while (x < row.length && row[x]) x++;
      d += `M${start} ${y}h${x - start}v1h${start - x}z`;
    }
  });
  return d;
}
