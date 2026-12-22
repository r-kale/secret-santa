/**
 * Cryptographically secure Secret Santa derangement matcher with exclusion rules.
 *
 * Guarantees:
 * - Uses Web Crypto CSPRNG (crypto.getRandomValues) with rejection sampling
 *   to eliminate modulo bias.
 * - Never assigns a participant to themselves.
 * - Respects mutual and one-way exclusion rules.
 * - Uses unbiased Fisher-Yates rejection sampling first (uniform over all valid
 *   matchings), seamlessly falling back to randomized MRV (Minimum Remaining
 *   Values) backtracking for heavily constrained exclusion graphs.
 */

export class MatchingError extends Error {
  /**
   * @param {string} message
   * @param {'TOO_FEW' | 'DUPLICATE_NAMES' | 'EMPTY_NAME' | 'IMPOSSIBLE'} code
   */
  constructor(message, code) {
    super(message);
    this.name = 'MatchingError';
    this.code = code;
  }
}

/**
 * Returns a uniformly distributed random integer in [0, max).
 * Uses rejection sampling over 32-bit unsigned integers to avoid modulo bias.
 * @param {number} max
 * @returns {number}
 */
export function csprngInt(max) {
  if (!Number.isInteger(max) || max <= 0) {
    throw new RangeError('max must be a positive integer');
  }
  if (max === 1) return 0;

  const limit = Math.floor(0x100000000 / max) * max;
  const buf = new Uint32Array(1);
  let value;
  do {
    crypto.getRandomValues(buf);
    value = buf[0];
  } while (value >= limit);
  return value % max;
}

/**
 * In-place Fisher-Yates shuffle using CSPRNG.
 * @template T
 * @param {T[]} array
 * @returns {T[]}
 */
export function csprngShuffle(array) {
  for (let i = array.length - 1; i > 0; i--) {
    const j = csprngInt(i + 1);
    const tmp = array[i];
    array[i] = array[j];
    array[j] = tmp;
  }
  return array;
}

/**
 * @typedef {Object} Participant
 * @property {string} id
 * @property {string} name
 * @property {string} [hint]
 */

/**
 * @typedef {Object} ExclusionRule
 * @property {string} fromId
 * @property {string} toId
 * @property {boolean} [mutual]
 */

/**
 * Builds the adjacency set of allowed recipient indices for each giver index.
 * @param {Participant[]} participants
 * @param {ExclusionRule[]} exclusions
 * @returns {{ allowed: number[][], blockedSet: Set<string> }}
 */
function buildConstraints(participants, exclusions) {
  const n = participants.length;
  const idToIndex = new Map();
  participants.forEach((p, idx) => idToIndex.set(p.id, idx));

  const blockedSet = new Set();
  for (let i = 0; i < n; i++) {
    blockedSet.add(`${i}:${i}`);
  }

  for (const rule of exclusions || []) {
    const fromIdx = idToIndex.get(rule.fromId);
    const toIdx = idToIndex.get(rule.toId);
    if (fromIdx === undefined || toIdx === undefined || fromIdx === toIdx) {
      continue;
    }
    blockedSet.add(`${fromIdx}:${toIdx}`);
    if (rule.mutual) {
      blockedSet.add(`${toIdx}:${fromIdx}`);
    }
  }

  const allowed = Array.from({ length: n }, () => []);
  for (let i = 0; i < n; i++) {
    for (let j = 0; j < n; j++) {
      if (!blockedSet.has(`${i}:${j}`)) {
        allowed[i].push(j);
      }
    }
  }

  return { allowed, blockedSet };
}

/**
 * Validates participants list before matching.
 * @param {Participant[]} participants
 */
export function validateParticipants(participants) {
  if (!Array.isArray(participants) || participants.length < 3) {
    throw new MatchingError(
      'At least 3 participants are required so nobody can deduce their own Secret Santa.',
      'TOO_FEW'
    );
  }

  const seenNames = new Set();
  for (const p of participants) {
    const trimmed = typeof p.name === 'string' ? p.name.trim() : '';
    if (!trimmed) {
      throw new MatchingError('Every participant must have a non-empty name.', 'EMPTY_NAME');
    }
    const normalized = trimmed.toLowerCase();
    if (seenNames.has(normalized)) {
      throw new MatchingError(
        `Duplicate participant name: "${trimmed}". Please distinguish names (e.g., add a last initial).`,
        'DUPLICATE_NAMES'
      );
    }
    seenNames.add(normalized);
  }
}

/**
 * Quickly checks whether at least one valid matching exists using Kuhn's
 * maximum bipartite matching algorithm (O(V * E)).
 * @param {number[][]} allowed
 * @returns {boolean}
 */
function hasValidMatching(allowed) {
  const n = allowed.length;
  const matchReceiver = new Int32Array(n).fill(-1);

  function tryAugment(giver, visited) {
    for (const receiver of allowed[giver]) {
      if (visited[receiver]) continue;
      visited[receiver] = 1;
      if (matchReceiver[receiver] === -1 || tryAugment(matchReceiver[receiver], visited)) {
        matchReceiver[receiver] = giver;
        return true;
      }
    }
    return false;
  }

  for (let giver = 0; giver < n; giver++) {
    if (allowed[giver].length === 0) return false;
    const visited = new Uint8Array(n);
    if (!tryAugment(giver, visited)) {
      return false;
    }
  }
  return true;
}

/**
 * Checks whether a participant set and exclusion rules can produce a valid draw.
 * @param {Participant[]} participants
 * @param {ExclusionRule[]} exclusions
 * @returns {{ feasible: boolean, reason?: string }}
 */
export function checkFeasibility(participants, exclusions = []) {
  try {
    validateParticipants(participants);
  } catch (err) {
    return { feasible: false, reason: err.message };
  }

  const { allowed } = buildConstraints(participants, exclusions);

  for (let i = 0; i < participants.length; i++) {
    if (allowed[i].length === 0) {
      return {
        feasible: false,
        reason: `${participants[i].name.trim()} has no eligible recipients left under the current exclusion rules.`,
      };
    }
  }

  // Also check every person can be received by someone
  const canBeDrawn = new Uint8Array(participants.length);
  for (let i = 0; i < participants.length; i++) {
    for (const r of allowed[i]) {
      canBeDrawn[r] = 1;
    }
  }
  for (let i = 0; i < participants.length; i++) {
    if (!canBeDrawn[i]) {
      return {
        feasible: false,
        reason: `Nobody is allowed to draw ${participants[i].name.trim()} under the current exclusion rules.`,
      };
    }
  }

  if (!hasValidMatching(allowed)) {
    return {
      feasible: false,
      reason: 'The combined exclusion rules make a valid pairing mathematically impossible. Please relax at least one rule.',
    };
  }

  return { feasible: true };
}

/**
 * Generates a valid Secret Santa matching where result[i] is the receiver
 * assigned to participants[i].
 *
 * @param {Participant[]} participants
 * @param {ExclusionRule[]} [exclusions=[]]
 * @returns {Array<{ giver: Participant, receiver: Participant }>}
 */
export function generateMatching(participants, exclusions = []) {
  validateParticipants(participants);
  const n = participants.length;
  const { allowed, blockedSet } = buildConstraints(participants, exclusions);

  // Fast feasibility proof before sampling
  const feasibility = checkFeasibility(participants, exclusions);
  if (!feasibility.feasible) {
    throw new MatchingError(feasibility.reason || 'No valid matching exists.', 'IMPOSSIBLE');
  }

  // Phase 1: Pure CSPRNG Fisher-Yates rejection sampling.
  // Mathematically exact uniform distribution over all valid matchings.
  const MAX_REJECTION_ATTEMPTS = 250;
  const perm = Array.from({ length: n }, (_, i) => i);

  for (let attempt = 0; attempt < MAX_REJECTION_ATTEMPTS; attempt++) {
    csprngShuffle(perm);
    let valid = true;
    for (let i = 0; i < n; i++) {
      if (blockedSet.has(`${i}:${perm[i]}`)) {
        valid = false;
        break;
      }
    }
    if (valid) {
      return perm.map((receiverIdx, giverIdx) => ({
        giver: participants[giverIdx],
        receiver: participants[receiverIdx],
      }));
    }
  }

  // Phase 2: Randomized MRV backtracking solver for tightly constrained graphs.
  const assignment = new Int32Array(n).fill(-1);
  const usedReceiver = new Uint8Array(n);

  function solve(assignedCount) {
    if (assignedCount === n) return true;

    // Select unassigned giver with Minimum Remaining Values (random tie-breaking)
    let bestGiver = -1;
    let bestCount = Infinity;
    let tieCount = 0;

    for (let g = 0; g < n; g++) {
      if (assignment[g] !== -1) continue;
      let count = 0;
      for (const r of allowed[g]) {
        if (!usedReceiver[r]) count++;
      }
      if (count === 0) return false;
      if (count < bestCount) {
        bestCount = count;
        bestGiver = g;
        tieCount = 1;
      } else if (count === bestCount) {
        tieCount++;
        if (csprngInt(tieCount) === 0) {
          bestGiver = g;
        }
      }
    }

    const candidates = allowed[bestGiver].filter((r) => !usedReceiver[r]);
    csprngShuffle(candidates);

    for (const receiver of candidates) {
      assignment[bestGiver] = receiver;
      usedReceiver[receiver] = 1;
      if (solve(assignedCount + 1)) {
        return true;
      }
      assignment[bestGiver] = -1;
      usedReceiver[receiver] = 0;
    }
    return false;
  }

  if (!solve(0)) {
    throw new MatchingError(
      'Unable to construct a valid Secret Santa assignment for these exclusion rules.',
      'IMPOSSIBLE'
    );
  }

  return Array.from(assignment, (receiverIdx, giverIdx) => ({
    giver: participants[giverIdx],
    receiver: participants[receiverIdx],
  }));
}
