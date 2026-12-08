// Notes grading behind a small interface so an AI grader can replace it later:
//
//   interface NotesGrader {
//     id: string
//     gradeNotes(notes: string, rubric: Concept[]): Promise<{ concepts: ConceptResult[] }>
//   }
//   ConceptResult = { id, credit: 0..1, matchedGroups: [{ label, term }], missingGroups: [label] }
//
// The default implementation is a deterministic keyword/concept rubric: each concept has groups
// of synonyms; a group is satisfied by any one term; the concept's credit is groupsHit / minGroups.

/** Lowercase, unify quotes and dashes/underscores/slashes to spaces, collapse whitespace. */
export function normalize(text) {
  return String(text ?? '')
    .toLowerCase()
    .replace(/[‘’ʼ]/g, "'")
    .replace(/[“”]/g, '"')
    .replace(/[‐-―\-_/]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

const escapeRe = (s) => s.replace(/[.+?^${}()|[\]\\]/g, '\\$&');

/**
 * Compile a rubric term into a regex.
 * `*` is a word-character wildcard ("revok*" matches revoke/revoked/revoking).
 * Terms match on word boundaries, so "tap" never matches inside "tapped".
 */
export function termRegex(term) {
  const t = normalize(term);
  const body = t.split('*').map(escapeRe).join('[a-z0-9]*');
  const tail = /[a-z0-9]$/.test(t) ? '(?![a-z0-9])' : '';
  return new RegExp(`(?<![a-z0-9])${body}${tail}`);
}

export function scoreConcept(normalizedNotes, concept) {
  const matchedGroups = [];
  const missingGroups = [];
  for (const group of concept.groups) {
    const term = group.terms.find((t) => termRegex(t).test(normalizedNotes));
    if (term) matchedGroups.push({ label: group.label ?? concept.label, term });
    else missingGroups.push(group.label ?? concept.label);
  }
  const needed = Math.min(concept.minGroups ?? concept.groups.length, concept.groups.length);
  const credit = needed ? Math.min(1, matchedGroups.length / needed) : 0;
  return { id: concept.id, credit, matchedGroups, missingGroups };
}

export const keywordNotesGrader = {
  id: 'keyword-rubric-v1',
  async gradeNotes(notes, rubric) {
    const text = normalize(notes);
    return { concepts: rubric.map((c) => scoreConcept(text, c)) };
  },
};
