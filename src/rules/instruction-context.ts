/**
 * Recognize only a direct prohibition at the start of the current clause.
 * Earlier defensive wording must not hide a later imperative.
 */
export function isNegatedInstruction(content: string, matchIndex: number): boolean {
  const clause = content.slice(0, matchIndex).split(/[.!?;:\n]|\b(?:but|however|then)\b/i).at(-1) ?? "";
  return /^\s*(?:please\s+)?(?:(?:you|the\s+agent)\s+)?(?:(?:must|should)\s+)?(?:never|do\s+not|don['\u2019]t|must\s+not|should\s+not)\s+(?:ever\s+)?$/i.test(clause);
}
