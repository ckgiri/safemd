// Invisible Unicode, handled with numeric code points only (no escape sequences that could turn into raw characters).

const isTag = (cp: number) => cp >= 0xe0000 && cp <= 0xe007f;
const isBidi = (cp: number) => (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069);
const isZeroWidth = (cp: number) => cp === 0x200b || cp === 0x200c || cp === 0x200d || cp === 0x2060 || cp === 0xfeff;

export const isInvisible = (cp: number) => isTag(cp) || isBidi(cp) || isZeroWidth(cp);

const ZWJ = 0x200d;
const ZWNJ = 0x200c;
const VS16 = 0xfe0f;
const BLACK_FLAG = 0x1f3f4;
const CANCEL_TAG = 0xe007f;

const EMOJI = /\p{Extended_Pictographic}/u;
const JOINING_SCRIPT =
  /[\p{Script=Arabic}\p{Script=Syriac}\p{Script=Devanagari}\p{Script=Bengali}\p{Script=Gurmukhi}\p{Script=Gujarati}\p{Script=Oriya}\p{Script=Tamil}\p{Script=Telugu}\p{Script=Kannada}\p{Script=Malayalam}\p{Script=Sinhala}\p{Script=Khmer}\p{Script=Myanmar}\p{Script=Mongolian}\p{Script=Tibetan}]/u;
const LETTER_OR_MARK = /[\p{L}\p{M}]/u;

/** Joiners inside emoji sequences and in Indic or Arabic-script words are part of normal text. */
function legitimateJoiner(cp: number, prev: string | undefined, next: string | undefined): boolean {
  if ((cp !== ZWJ && cp !== ZWNJ) || !prev || !next) return false;
  const prevCp = prev.codePointAt(0)!;
  if (cp === ZWJ && (EMOJI.test(prev) || prevCp === VS16 || (prevCp >= 0x1f3fb && prevCp <= 0x1f3ff)) && EMOJI.test(next)) return true;
  return JOINING_SCRIPT.test(prev) && LETTER_OR_MARK.test(next);
}

/** Flag emoji for England, Scotland and Wales: a black flag, lowercase tag letters, then a cancel tag. */
function flagTagRange(chars: string[], k: number): number {
  if (chars[k]!.codePointAt(0) !== BLACK_FLAG) return 0;
  let j = k + 1;
  while (j < chars.length && j - k <= 8) {
    const cp = chars[j]!.codePointAt(0)!;
    if (cp === CANCEL_TAG) return j - k >= 3 ? j - k : 0;
    if (!((cp >= 0xe0030 && cp <= 0xe0039) || (cp >= 0xe0061 && cp <= 0xe007a))) return 0;
    j++;
  }
  return 0;
}

/** Removes invisible characters, keeping emoji, flag emoji and Indic or Arabic-script joiners. Returns how many were removed. */
export function removeInvisible(text: string): { text: string; removed: number; tags: number } {
  let quick = false;
  for (const ch of text) {
    if (isInvisible(ch.codePointAt(0)!)) {
      quick = true;
      break;
    }
  }
  if (!quick) return { text, removed: 0, tags: 0 };

  const chars = Array.from(text);
  let out = "";
  let removed = 0;
  let tags = 0;
  for (let k = 0; k < chars.length; k++) {
    const flag = flagTagRange(chars, k);
    if (flag) {
      out += chars.slice(k, k + flag + 1).join("");
      k += flag;
      continue;
    }
    const ch = chars[k]!;
    const cp = ch.codePointAt(0)!;
    if (isInvisible(cp) && !legitimateJoiner(cp, chars[k - 1], chars[k + 1]) && !(cp === 0xfeff && k === 0)) {
      removed++;
      if (isTag(cp)) tags++;
      continue;
    }
    out += ch;
  }
  return { text: out, removed, tags };
}
