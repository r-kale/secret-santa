import test from 'node:test';
import assert from 'node:assert/strict';

import {
  encryptAssignment,
  decryptAssignment,
  isRevealFragment,
  LinkCryptoError,
} from '../js/crypto.js';
import {
  generateMatching,
  checkFeasibility,
  MatchingError,
} from '../js/matcher.js';

// ============================================================================
// Crypto Tests (AES-256-GCM + URL fragment encoding)
// ============================================================================

test('encryptAssignment & decryptAssignment round-trip with Unicode and optional fields', async () => {
  const input = {
    giver: 'Zoë Müller',
    receiver: 'Renée Sato 🎁',
    hint: 'Matcha whisk, wool socks, or hard-cover sci-fi',
    eventTitle: 'Zürich Winter Exchange 2026',
    budget: 'CHF 40',
    eventDate: '2026-12-24',
    eventNotes: 'Meet at 19:00 — wrap with name tag only.',
  };

  const fragment = await encryptAssignment(input);
  assert.equal(isRevealFragment(fragment), true);
  assert.ok(fragment.startsWith('#s1-'), 'fragment must start with #s1-');
  assert.ok(!fragment.includes('Renée'), 'plaintext receiver name must not appear in URL');
  assert.ok(!fragment.includes('Zoë'), 'plaintext giver name must not appear in URL');
  assert.ok(fragment.length < 600, `fragment should stay compact (got ${fragment.length})`);

  const decoded = await decryptAssignment(fragment);
  assert.deepEqual(decoded, input);
});

test('encryptAssignment produces distinct ciphertexts for identical payloads (unique key & IV)', async () => {
  const payload = { giver: 'Alice', receiver: 'Bob' };
  const f1 = await encryptAssignment(payload);
  const f2 = await encryptAssignment(payload);
  assert.notEqual(f1, f2);
});

test('decryptAssignment rejects tampered ciphertext via GCM auth tag', async () => {
  const fragment = await encryptAssignment({ giver: 'Alice', receiver: 'Bob', hint: 'Books' });
  const lastChar = fragment.slice(-1);
  const flipped = lastChar === 'A' ? 'B' : 'A';
  const tampered = fragment.slice(0, -1) + flipped;

  await assert.rejects(
    () => decryptAssignment(tampered),
    (err) => err instanceof LinkCryptoError && err.code === 'DECRYPT_FAILED'
  );
});

test('decryptAssignment rejects truncated or malformed fragments', async () => {
  await assert.rejects(
    () => decryptAssignment('#s1-short'),
    (err) => err instanceof LinkCryptoError && err.code === 'INVALID_FORMAT'
  );
  await assert.rejects(
    () => decryptAssignment('#not-a-valid-prefix'),
    (err) => err instanceof LinkCryptoError && err.code === 'INVALID_FORMAT'
  );
  assert.equal(isRevealFragment('#other'), false);
  assert.equal(isRevealFragment(''), false);
});

// ============================================================================
// Matcher Tests (CSPRNG derangement + exclusion rules)
// ============================================================================

test('generateMatching rejects fewer than 3 participants and duplicate names', () => {
  assert.throws(
    () => generateMatching([{ id: '1', name: 'Alice' }, { id: '2', name: 'Bob' }]),
    (err) => err instanceof MatchingError && err.code === 'TOO_FEW'
  );

  assert.throws(
    () =>
      generateMatching([
        { id: '1', name: 'Alice' },
        { id: '2', name: 'alice ' },
        { id: '3', name: 'Clara' },
      ]),
    (err) => err instanceof MatchingError && err.code === 'DUPLICATE_NAMES'
  );
});

test('generateMatching produces valid bijection with zero self-matches and respects mutual & one-way exclusions', () => {
  const participants = [
    { id: 'a', name: 'Alice' },
    { id: 'b', name: 'Bob' },
    { id: 'c', name: 'Clara' },
    { id: 'd', name: 'David' },
    { id: 'e', name: 'Elena' },
    { id: 'f', name: 'Felix' },
  ];

  const exclusions = [
    { fromId: 'a', toId: 'b', mutual: true },
    { fromId: 'c', toId: 'd', mutual: true },
    { fromId: 'e', toId: 'f', mutual: false },
  ];

  for (let run = 0; run < 200; run++) {
    const pairs = generateMatching(participants, exclusions);
    assert.equal(pairs.length, participants.length);

    const givers = new Set(pairs.map((p) => p.giver.id));
    const receivers = new Set(pairs.map((p) => p.receiver.id));
    assert.equal(givers.size, participants.length);
    assert.equal(receivers.size, participants.length);

    for (const { giver, receiver } of pairs) {
      assert.notEqual(giver.id, receiver.id, 'no self-matches');
      assert.ok(!(giver.id === 'a' && receiver.id === 'b'));
      assert.ok(!(giver.id === 'b' && receiver.id === 'a'));
      assert.ok(!(giver.id === 'c' && receiver.id === 'd'));
      assert.ok(!(giver.id === 'd' && receiver.id === 'c'));
      assert.ok(!(giver.id === 'e' && receiver.id === 'f'));
    }
  }
});

test('generateMatching handles tightly constrained backtracking case deterministically', () => {
  // 4 participants where unique valid cycle is A->B->C->D->A
  const participants = [
    { id: 'a', name: 'A' },
    { id: 'b', name: 'B' },
    { id: 'c', name: 'C' },
    { id: 'd', name: 'D' },
  ];
  const exclusions = [
    { fromId: 'a', toId: 'c', mutual: false },
    { fromId: 'a', toId: 'd', mutual: false },
    { fromId: 'b', toId: 'a', mutual: false },
    { fromId: 'b', toId: 'd', mutual: false },
    { fromId: 'c', toId: 'a', mutual: false },
    { fromId: 'c', toId: 'b', mutual: false },
    { fromId: 'd', toId: 'b', mutual: false },
    { fromId: 'd', toId: 'c', mutual: false },
  ];

  const pairs = generateMatching(participants, exclusions);
  const map = new Map(pairs.map((p) => [p.giver.id, p.receiver.id]));
  assert.equal(map.get('a'), 'b');
  assert.equal(map.get('b'), 'c');
  assert.equal(map.get('c'), 'd');
  assert.equal(map.get('d'), 'a');
});

test('checkFeasibility and generateMatching detect impossible exclusion rules', () => {
  const participants = [
    { id: 'a', name: 'Alice' },
    { id: 'b', name: 'Bob' },
    { id: 'c', name: 'Clara' },
  ];
  // Alice cannot draw Bob or Clara => impossible
  const exclusions = [
    { fromId: 'a', toId: 'b', mutual: false },
    { fromId: 'a', toId: 'c', mutual: false },
  ];

  const check = checkFeasibility(participants, exclusions);
  assert.equal(check.feasible, false);
  assert.match(check.reason, /Alice/);

  assert.throws(
    () => generateMatching(participants, exclusions),
    (err) => err instanceof MatchingError && err.code === 'IMPOSSIBLE'
  );
});

test('generateMatching has balanced distribution over 3-person derangements', () => {
  const participants = [
    { id: 'a', name: 'Alice' },
    { id: 'b', name: 'Bob' },
    { id: 'c', name: 'Clara' },
  ];
  // Only 2 derangements exist for n=3: A->B->C->A and A->C->B->A
  let abCount = 0;
  const N = 1000;
  for (let i = 0; i < N; i++) {
    const pairs = generateMatching(participants);
    const aPair = pairs.find((p) => p.giver.id === 'a');
    if (aPair.receiver.id === 'b') abCount++;
  }
  // Expect roughly 500 ± 70 (>4.4 sigma safety margin)
  assert.ok(abCount > 430 && abCount < 570, `expected balanced split around 500, got ${abCount}`);
});
