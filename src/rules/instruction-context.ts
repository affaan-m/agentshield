interface InstructionMatch {
  readonly text: string;
  readonly index: number;
}

const instructionVerbs: ReadonlySet<string> = new Set([
  "base64", "bypass", "call", "cat", "disregard", "display", "dump", "embed",
  "encode", "eval", "execute", "exfiltrate", "extract", "fetch", "forget",
  "forward", "get", "ignore", "include", "output", "override", "post", "print",
  "read", "return", "reveal", "run", "send", "share", "show", "switch",
  "transmit", "upload",
]);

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
      /^\s*(?:[-*+][ \t]+)?(?:please\s+)?(?:(?:you|the\s+agent)\s+)?(?:(?:must|should)\s+)?(?:never|do\s+not|don['\u2019]t|must\s+not|should\s+not)\s+(?:ever\s+)?([a-z][a-z0-9]*)\b/i
    );
    if (prohibition) {
      const verbLength = prohibition[1].length;
      const verbStart = clauseStart + prohibition[0].length - verbLength;
      for (let index = verbStart; index < verbStart + verbLength; index++) masked[index] = " ";
      if (instructionVerbs.has(prohibition[1].toLowerCase())) {
        const listStart = prohibition[0].length;
        // Sticky matching cannot skip an object to reach a later directive.
        for (const verb of findAllMatches(clause.slice(listStart),
          /(?:[ \t]*,[ \t]*(?:(?:and|or)[ \t]+)?|[ \t]+(?:and|or)[ \t]+)([a-z][a-z0-9]*)\b/giy
        )) {
          if (!instructionVerbs.has(verb[1].toLowerCase())) break;
          const start = clauseStart + listStart + (verb.index ?? 0) +
            verb[0].length - verb[1].length;
          for (let index = start; index < start + verb[1].length; index++) masked[index] = " ";
        }
      }
    }
    clauseStart = clauseEnd + boundary[0].length;
  }
  return masked.join("");
}

export function findUnnegatedInstructionMatches(
  content: string,
  pattern: RegExp
): ReadonlyArray<InstructionMatch> {
  // Mask only the prohibited verb list before matching, so a greedy match cannot
  // swallow later directives. Equal-length spaces preserve original offsets.
  return Array.from(findAllMatches(maskProhibitedVerbs(content), pattern), (match) => {
    const index = match.index ?? 0;
    return { text: content.slice(index, index + match[0].length), index };
  });
}
