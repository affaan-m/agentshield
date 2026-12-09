interface InstructionMatch {
  readonly text: string;
  readonly index: number;
}

function findAllMatches(content: string, pattern: RegExp): IterableIterator<RegExpMatchArray> {
  const flags = pattern.flags.includes("g") ? pattern.flags : `${pattern.flags}g`;
  return content.matchAll(new RegExp(pattern.source, flags));
}

function maskProhibitedVerbs(content: string): string {
  const masked = content.split("");
  let clauseStart = 0;
  for (const boundary of findAllMatches(content, /[.!?;:\n]|\b(?:but|however|then)\b|$/gi)) {
    const clauseEnd = boundary.index ?? content.length;
    const clause = content.slice(clauseStart, clauseEnd);
    const [prohibition] = findAllMatches(clause,
      /^\s*(?:[-*+][ \t]+)?(?:please\s+)?(?:(?:you|the\s+agent)\s+)?(?:(?:must|should)\s+)?(?:never|do\s+not|don['\u2019]t|must\s+not|should\s+not)\s+(?:ever\s+)?([a-z]+)/i
    );
    if (prohibition) {
      const verbLength = prohibition[1].length;
      const verbStart = clauseStart + prohibition[0].length - verbLength;
      for (let index = verbStart; index < verbStart + verbLength; index++) masked[index] = " ";
    }
    clauseStart = clauseEnd + boundary[0].length;
  }
  return masked.join("");
}

export function findUnnegatedInstructionMatches(
  content: string,
  pattern: RegExp
): ReadonlyArray<InstructionMatch> {
  // Mask only the prohibited verb before matching, so a greedy match cannot
  // swallow later directives. Equal-length spaces preserve original offsets.
  return Array.from(findAllMatches(maskProhibitedVerbs(content), pattern), (match) => {
    const index = match.index ?? 0;
    return { text: content.slice(index, index + match[0].length), index };
  });
}
