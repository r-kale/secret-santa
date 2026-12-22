import { encryptAssignment, decryptAssignment, isRevealFragment } from './crypto.js';
import { generateMatching, checkFeasibility } from './matcher.js';
import { renderPrivacyAudit } from './privacy.js';

/**
 * Application state is strictly held in volatile RAM.
 * Zero cookies, zero localStorage, zero sessionStorage, zero network requests.
 */
let nextParticipantUid = 1;

function createParticipant(name = '', hint = '') {
  return {
    id: `p_${nextParticipantUid++}`,
    name,
    hint,
  };
}

const state = {
  eventTitle: '',
  budget: '',
  eventDate: '',
  eventNotes: '',
  participants: [createParticipant(), createParticipant(), createParticipant()],
  exclusions: [], // { id, fromId, toId, mutual }
  exclusionMutual: true,
  /**
   * Blind mode output:
   * Only stores { id, giverName, url, sent } — NEVER retains plaintext receiver!
   */
  sealedLinks: null,
  /**
   * Decrypted recipient state (only active in reveal mode).
   */
  revealPayload: null,
  isRevealed: false,
};

// ============================================================================
// DOM References
// ============================================================================

const els = {
  headerTelemetry: document.getElementById('header-telemetry'),
  organizerView: document.getElementById('organizer-view'),
  revealView: document.getElementById('reveal-view'),

  // Event inputs
  eventTitle: document.getElementById('event-title'),
  eventBudget: document.getElementById('event-budget'),
  eventDate: document.getElementById('event-date'),
  eventNotes: document.getElementById('event-notes'),

  // Participants
  participantsList: document.getElementById('participants-list'),
  participantCount: document.getElementById('participant-count'),
  btnAddParticipant: document.getElementById('btn-add-participant'),
  btnToggleBulk: document.getElementById('btn-toggle-bulk'),
  bulkPanel: document.getElementById('bulk-panel'),
  bulkInput: document.getElementById('bulk-input'),
  btnBulkApply: document.getElementById('btn-bulk-apply'),
  btnBulkCancel: document.getElementById('btn-bulk-cancel'),

  // Exclusions
  exclusionFrom: document.getElementById('exclusion-from'),
  exclusionTo: document.getElementById('exclusion-to'),
  btnExclusionDir: document.getElementById('btn-exclusion-dir'),
  btnAddExclusion: document.getElementById('btn-add-exclusion'),
  exclusionHint: document.getElementById('exclusion-hint'),
  exclusionsList: document.getElementById('exclusions-list'),
  feasibilityAlert: document.getElementById('feasibility-alert'),

  // Generate & results
  btnGenerate: document.getElementById('btn-generate'),
  generateError: document.getElementById('generate-error'),
  resultsSection: document.getElementById('results-section'),
  linksList: document.getElementById('links-list'),
  blindProgress: document.getElementById('blind-progress'),
  btnRedraw: document.getElementById('btn-redraw'),
  btnClearAll: document.getElementById('btn-clear-all'),

  // Reveal view
  revealErrorBox: document.getElementById('reveal-error-box'),
  revealErrorText: document.getElementById('reveal-error-text'),
  revealCard: document.getElementById('reveal-card'),
  revealSealBadge: document.getElementById('reveal-seal-badge'),
  revealEventTitle: document.getElementById('reveal-event-title'),
  revealSalutation: document.getElementById('reveal-salutation'),
  revealSealedBlock: document.getElementById('reveal-sealed-block'),
  btnBreakSeal: document.getElementById('btn-break-seal'),
  revealOpenBlock: document.getElementById('reveal-open-block'),
  matchName: document.getElementById('match-name'),
  matchHintBox: document.getElementById('match-hint-box'),
  matchHintText: document.getElementById('match-hint-text'),
  revealMetaGrid: document.getElementById('reveal-meta-grid'),
  btnHideMatch: document.getElementById('btn-hide-match'),
  revealFootnote: document.getElementById('reveal-footnote'),
  btnCreateOwn: document.getElementById('btn-create-own'),
  btnErrorCreateOwn: document.getElementById('btn-error-create-own'),

  // Privacy Audit drawer
  btnOpenAudit: document.getElementById('btn-open-audit'),
  btnFooterAudit: document.getElementById('btn-footer-audit'),
  auditBackdrop: document.getElementById('audit-backdrop'),
  btnCloseAudit: document.getElementById('btn-close-audit'),
  btnRefreshAudit: document.getElementById('btn-refresh-audit'),
  btnWipeSession: document.getElementById('btn-wipe-session'),
};

// ============================================================================
// Helpers
// ============================================================================

function getBaseShareUrl() {
  const url = new URL(window.location.href);
  url.hash = '';
  url.search = '';
  return url.toString();
}

function getNamedParticipants() {
  return state.participants.filter((p) => p.name.trim().length > 0);
}

function formatDateReadable(isoDate) {
  if (!isoDate) return '';
  const parts = isoDate.split('-').map(Number);
  if (parts.length !== 3 || parts.some(Number.isNaN)) return isoDate;
  const dateObj = new Date(Date.UTC(parts[0], parts[1] - 1, parts[2]));
  return dateObj.toLocaleDateString(undefined, {
    year: 'numeric',
    month: 'long',
    day: 'numeric',
    timeZone: 'UTC',
  });
}

async function copyText(text) {
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    await navigator.clipboard.writeText(text);
    return;
  }
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.className = 'sr-only';
  document.body.appendChild(ta);
  ta.select();
  document.execCommand('copy');
  document.body.removeChild(ta);
}

function showAlert(el, message) {
  if (!message) {
    el.textContent = '';
    el.classList.add('hidden');
    return;
  }
  el.textContent = message;
  el.classList.remove('hidden');
}

function createRemoveIcon() {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('width', '14');
  svg.setAttribute('height', '14');
  svg.setAttribute('viewBox', '0 0 14 14');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '1.6');
  svg.setAttribute('aria-hidden', 'true');
  const p = document.createElementNS('http://www.w3.org/2000/svg', 'path');
  p.setAttribute('d', 'M3.5 3.5L10.5 10.5M10.5 3.5L3.5 10.5');
  svg.appendChild(p);
  return svg;
}

function createCheckIcon() {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('width', '12');
  svg.setAttribute('height', '12');
  svg.setAttribute('viewBox', '0 0 12 12');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2');
  svg.setAttribute('aria-hidden', 'true');
  const p = document.createElementNS('http://www.w3.org/2000/svg', 'path');
  p.setAttribute('d', 'M2.2 6.2L4.8 8.8L9.8 3.2');
  svg.appendChild(p);
  return svg;
}

// ============================================================================
// Organizer Rendering
// ============================================================================

function renderParticipants() {
  els.participantsList.replaceChildren();

  state.participants.forEach((participant, index) => {
    const row = document.createElement('div');
    row.className = 'participant-row';
    row.dataset.id = participant.id;

    const num = document.createElement('span');
    num.className = 'row-num';
    num.textContent = String(index + 1).padStart(2, '0');

    const nameInput = document.createElement('input');
    nameInput.type = 'text';
    nameInput.className = 'input input-name';
    nameInput.placeholder = `Participant ${index + 1}`;
    nameInput.value = participant.name;
    nameInput.maxLength = 60;
    nameInput.autocomplete = 'off';
    nameInput.setAttribute('aria-label', `Participant ${index + 1} name`);
    nameInput.addEventListener('input', (e) => {
      participant.name = e.target.value;
      invalidateGeneratedLinksIfDirty();
      updateParticipantStatsAndSelectors();
    });
    nameInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && index === state.participants.length - 1 && participant.name.trim()) {
        e.preventDefault();
        addParticipantRow(true);
      }
    });

    const hintInput = document.createElement('input');
    hintInput.type = 'text';
    hintInput.className = 'input input-hint';
    hintInput.placeholder = 'Optional gift hint or wishlist';
    hintInput.value = participant.hint;
    hintInput.maxLength = 180;
    hintInput.autocomplete = 'off';
    hintInput.setAttribute('aria-label', `Participant ${index + 1} gift hint`);
    hintInput.addEventListener('input', (e) => {
      participant.hint = e.target.value;
      invalidateGeneratedLinksIfDirty();
    });

    const removeBtn = document.createElement('button');
    removeBtn.type = 'button';
    removeBtn.className = 'btn-icon';
    removeBtn.disabled = state.participants.length <= 3;
    removeBtn.title = 'Remove participant';
    removeBtn.setAttribute('aria-label', `Remove participant ${index + 1}`);
    removeBtn.appendChild(createRemoveIcon());
    removeBtn.addEventListener('click', () => removeParticipant(participant.id));

    row.append(num, nameInput, hintInput, removeBtn);
    els.participantsList.appendChild(row);
  });

  updateParticipantStatsAndSelectors();
}

function updateParticipantStatsAndSelectors() {
  const named = getNamedParticipants();
  els.participantCount.textContent = `${named.length} ready (min. 3)`;

  // Prune any exclusions referencing removed participants
  const validIds = new Set(state.participants.map((p) => p.id));
  state.exclusions = state.exclusions.filter((ex) => validIds.has(ex.fromId) && validIds.has(ex.toId));

  const prevFrom = els.exclusionFrom.value;
  const prevTo = els.exclusionTo.value;

  const populateSelect = (selectEl, placeholder) => {
    selectEl.replaceChildren();
    const def = document.createElement('option');
    def.value = '';
    def.textContent = placeholder;
    selectEl.appendChild(def);
    for (const p of named) {
      const opt = document.createElement('option');
      opt.value = p.id;
      opt.textContent = p.name.trim();
      selectEl.appendChild(opt);
    }
  };

  populateSelect(els.exclusionFrom, 'Select person A…');
  populateSelect(els.exclusionTo, 'Select person B…');

  if (named.some((p) => p.id === prevFrom)) els.exclusionFrom.value = prevFrom;
  if (named.some((p) => p.id === prevTo)) els.exclusionTo.value = prevTo;

  renderExclusions();
  updateFeasibilityPreview();
}

function addParticipantRow(focusNew = false) {
  if (state.participants.length >= 150) return;
  const p = createParticipant();
  state.participants.push(p);
  invalidateGeneratedLinksIfDirty();
  renderParticipants();
  if (focusNew) {
    const newInput = els.participantsList.querySelector(
      `.participant-row[data-id="${p.id}"] .input-name`
    );
    if (newInput) newInput.focus();
  }
}

function removeParticipant(id) {
  if (state.participants.length <= 3) return;
  state.participants = state.participants.filter((p) => p.id !== id);
  state.exclusions = state.exclusions.filter((ex) => ex.fromId !== id && ex.toId !== id);
  invalidateGeneratedLinksIfDirty();
  renderParticipants();
}

function renderExclusions() {
  els.exclusionsList.replaceChildren();
  const byId = new Map(state.participants.map((p) => [p.id, p]));

  for (const ex of state.exclusions) {
    const fromP = byId.get(ex.fromId);
    const toP = byId.get(ex.toId);
    if (!fromP || !toP || !fromP.name.trim() || !toP.name.trim()) continue;

    const chip = document.createElement('div');
    chip.className = 'exclusion-chip';

    const fromSpan = document.createElement('span');
    fromSpan.textContent = fromP.name.trim();

    const opSpan = document.createElement('span');
    opSpan.className = 'exclusion-op';
    opSpan.textContent = ex.mutual ? '↮' : '↛';
    opSpan.title = ex.mutual ? 'Cannot draw each other' : 'Cannot draw';

    const toSpan = document.createElement('span');
    toSpan.textContent = toP.name.trim();

    const removeBtn = document.createElement('button');
    removeBtn.type = 'button';
    removeBtn.className = 'chip-remove';
    removeBtn.setAttribute('aria-label', `Remove exclusion between ${fromP.name.trim()} and ${toP.name.trim()}`);
    removeBtn.appendChild(createRemoveIcon());
    removeBtn.addEventListener('click', () => {
      state.exclusions = state.exclusions.filter((item) => item.id !== ex.id);
      invalidateGeneratedLinksIfDirty();
      renderExclusions();
      updateFeasibilityPreview();
    });

    chip.append(fromSpan, opSpan, toSpan, removeBtn);
    els.exclusionsList.appendChild(chip);
  }
}

function updateFeasibilityPreview() {
  const named = getNamedParticipants();
  if (named.length < 3) {
    showAlert(els.feasibilityAlert, '');
    return;
  }
  const result = checkFeasibility(named, state.exclusions);
  if (!result.feasible) {
    showAlert(els.feasibilityAlert, result.reason);
  } else {
    showAlert(els.feasibilityAlert, '');
  }
}

function invalidateGeneratedLinksIfDirty() {
  showAlert(els.generateError, '');
  if (state.sealedLinks) {
    state.sealedLinks = null;
    els.resultsSection.classList.add('hidden');
    els.linksList.replaceChildren();
  }
}

function renderSealedLinks() {
  if (!state.sealedLinks) {
    els.resultsSection.classList.add('hidden');
    return;
  }

  els.resultsSection.classList.remove('hidden');
  els.linksList.replaceChildren();

  const updateProgress = () => {
    const sentCount = state.sealedLinks.filter((item) => item.sent).length;
    els.blindProgress.textContent = `${sentCount} / ${state.sealedLinks.length} shared`;
  };
  updateProgress();

  for (const item of state.sealedLinks) {
    const row = document.createElement('div');
    row.className = `link-row${item.sent ? ' is-sent' : ''}`;

    const personWrap = document.createElement('div');
    personWrap.className = 'link-person';

    const checkBtn = document.createElement('button');
    checkBtn.type = 'button';
    checkBtn.className = 'link-status-box';
    checkBtn.setAttribute('aria-pressed', String(item.sent));
    checkBtn.setAttribute('aria-label', `Mark ${item.giverName}'s link as shared`);
    checkBtn.title = item.sent ? 'Marked as shared' : 'Mark as shared';
    checkBtn.appendChild(createCheckIcon());
    checkBtn.addEventListener('click', () => {
      item.sent = !item.sent;
      row.classList.toggle('is-sent', item.sent);
      checkBtn.setAttribute('aria-pressed', String(item.sent));
      updateProgress();
    });

    const nameWrap = document.createElement('div');
    nameWrap.className = 'link-name-wrap';

    const nameSpan = document.createElement('span');
    nameSpan.className = 'link-name';
    nameSpan.textContent = item.giverName;

    const metaSpan = document.createElement('span');
    metaSpan.className = 'link-meta';
    metaSpan.textContent = `AES-256-GCM · ${item.url.length} chars · Match sealed`;

    nameWrap.append(nameSpan, metaSpan);
    personWrap.append(checkBtn, nameWrap);

    const actions = document.createElement('div');
    actions.className = 'link-actions';

    const copyLinkBtn = document.createElement('button');
    copyLinkBtn.type = 'button';
    copyLinkBtn.className = 'btn btn-secondary btn-sm';
    copyLinkBtn.textContent = 'Copy Link';
    copyLinkBtn.addEventListener('click', async () => {
      try {
        await copyText(item.url);
        item.sent = true;
        row.classList.add('is-sent');
        checkBtn.setAttribute('aria-pressed', 'true');
        updateProgress();
        copyLinkBtn.textContent = 'Copied';
        copyLinkBtn.classList.add('btn-copied');
        window.setTimeout(() => {
          copyLinkBtn.textContent = 'Copy Link';
          copyLinkBtn.classList.remove('btn-copied');
        }, 1800);
      } catch {
        showAlert(els.generateError, 'Clipboard access was blocked by the browser.');
      }
    });

    const copyMsgBtn = document.createElement('button');
    copyMsgBtn.type = 'button';
    copyMsgBtn.className = 'btn btn-ghost btn-sm';
    copyMsgBtn.textContent = 'Copy Invite';
    copyMsgBtn.title = 'Copy a ready-to-send private message with the link';
    copyMsgBtn.addEventListener('click', async () => {
      const titlePart = state.eventTitle.trim() ? ` for ${state.eventTitle.trim()}` : '';
      const msg = `Hi ${item.giverName}, here is your private Secret Santa link${titlePart} (encrypted, for your eyes only):\n${item.url}`;
      try {
        await copyText(msg);
        item.sent = true;
        row.classList.add('is-sent');
        checkBtn.setAttribute('aria-pressed', 'true');
        updateProgress();
        copyMsgBtn.textContent = 'Copied';
        copyMsgBtn.classList.add('btn-copied');
        window.setTimeout(() => {
          copyMsgBtn.textContent = 'Copy Invite';
          copyMsgBtn.classList.remove('btn-copied');
        }, 1800);
      } catch {
        showAlert(els.generateError, 'Clipboard access was blocked by the browser.');
      }
    });

    actions.append(copyMsgBtn, copyLinkBtn);
    row.append(personWrap, actions);
    els.linksList.appendChild(row);
  }
}

async function handleGenerateDraw() {
  showAlert(els.generateError, '');

  const named = getNamedParticipants();
  if (!window.crypto || !window.crypto.subtle) {
    showAlert(
      els.generateError,
      'Web Crypto API is unavailable in this browser context. Please open this page over HTTPS or localhost.'
    );
    return;
  }

  let pairs;
  try {
    pairs = generateMatching(named, state.exclusions);
  } catch (err) {
    showAlert(els.generateError, err.message || 'Could not generate a valid matching.');
    return;
  }

  els.btnGenerate.disabled = true;
  els.btnGenerate.textContent = 'Sealing Links…';

  try {
    const baseUrl = getBaseShareUrl();
    const sealed = [];

    for (const pair of pairs) {
      const fragment = await encryptAssignment({
        giver: pair.giver.name.trim(),
        receiver: pair.receiver.name.trim(),
        hint: pair.receiver.hint.trim(),
        eventTitle: state.eventTitle.trim(),
        budget: state.budget.trim(),
        eventDate: state.eventDate.trim(),
        eventNotes: state.eventNotes.trim(),
      });

      sealed.push({
        id: pair.giver.id,
        giverName: pair.giver.name.trim(),
        url: `${baseUrl}${fragment}`,
        sent: false,
      });
    }

    // Immediately erase plaintext pairings array so the organizer stays strictly blind.
    pairs.length = 0;
    pairs = null;

    state.sealedLinks = sealed;
    renderSealedLinks();
    els.resultsSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
  } catch (err) {
    showAlert(els.generateError, err.message || 'Encryption failed.');
  } finally {
    els.btnGenerate.disabled = false;
    els.btnGenerate.textContent = 'Generate Sealed Links';
  }
}

// ============================================================================
// Recipient Reveal Mode (#s1-...)
// ============================================================================

async function enterRevealMode(hash) {
  els.organizerView.classList.add('hidden');
  els.revealView.classList.remove('hidden');
  els.revealErrorBox.classList.add('hidden');
  els.revealCard.classList.add('hidden');
  els.revealFootnote.classList.add('hidden');

  state.revealPayload = null;
  state.isRevealed = false;
  els.matchName.textContent = '';
  els.matchHintText.textContent = '';

  try {
    const payload = await decryptAssignment(hash);
    state.revealPayload = payload;

    els.revealEventTitle.textContent = payload.eventTitle || 'Secret Santa Exchange';
    els.revealSalutation.textContent = `Private assignment for ${payload.giver}`;
    els.revealSealBadge.textContent = 'SEALED';
    els.revealSealedBlock.classList.remove('hidden');
    els.revealOpenBlock.classList.add('hidden');
    els.revealCard.classList.remove('hidden');
    els.revealFootnote.classList.remove('hidden');
  } catch (err) {
    els.revealErrorText.textContent =
      err.message || 'This secret link could not be decrypted. Ask the organizer to re-copy the complete URL.';
    els.revealErrorBox.classList.remove('hidden');
  }
}

function showRevealedMatch() {
  if (!state.revealPayload) return;
  const p = state.revealPayload;
  state.isRevealed = true;

  els.revealSealBadge.textContent = 'OPENED';
  els.matchName.textContent = p.receiver;

  if (p.hint) {
    els.matchHintText.textContent = p.hint;
    els.matchHintBox.classList.remove('hidden');
  } else {
    els.matchHintText.textContent = '';
    els.matchHintBox.classList.add('hidden');
  }

  // Build event metadata grid only if any details exist
  els.revealMetaGrid.replaceChildren();
  const metaItems = [];
  if (p.budget) metaItems.push({ label: 'Budget', value: p.budget, full: false });
  if (p.eventDate) metaItems.push({ label: 'Exchange Date', value: formatDateReadable(p.eventDate), full: false });
  if (p.eventNotes) metaItems.push({ label: 'Event Notes', value: p.eventNotes, full: true });

  if (metaItems.length > 0) {
    for (const item of metaItems) {
      const box = document.createElement('div');
      if (item.full) box.className = 'event-meta-full';
      const k = document.createElement('p');
      k.className = 'meta-key';
      k.textContent = item.label;
      const v = document.createElement('p');
      v.className = 'meta-val';
      v.textContent = item.value;
      box.append(k, v);
      els.revealMetaGrid.appendChild(box);
    }
    els.revealMetaGrid.classList.remove('hidden');
  } else {
    els.revealMetaGrid.classList.add('hidden');
  }

  els.revealSealedBlock.classList.add('hidden');
  els.revealOpenBlock.classList.remove('hidden');
}

function hideRevealedMatch() {
  state.isRevealed = false;
  els.revealSealBadge.textContent = 'SEALED';
  // Purge recipient name from DOM immediately when hidden
  els.matchName.textContent = '';
  els.matchHintText.textContent = '';
  els.revealMetaGrid.replaceChildren();
  els.revealOpenBlock.classList.add('hidden');
  els.revealSealedBlock.classList.remove('hidden');
}

function navigateToOrganizer() {
  state.revealPayload = null;
  state.isRevealed = false;
  els.matchName.textContent = '';
  els.matchHintText.textContent = '';
  if (window.location.hash) {
    window.history.replaceState(null, '', getBaseShareUrl());
  }
  els.revealView.classList.add('hidden');
  els.organizerView.classList.remove('hidden');
}

// ============================================================================
// Privacy Audit Drawer & Session Wipe
// ============================================================================

function openAuditDrawer() {
  renderPrivacyAudit(els.auditBackdrop);
  els.auditBackdrop.classList.remove('hidden');
  els.btnCloseAudit.focus();
}

function closeAuditDrawer() {
  els.auditBackdrop.classList.add('hidden');
}

function wipeSessionMemory() {
  state.eventTitle = '';
  state.budget = '';
  state.eventDate = '';
  state.eventNotes = '';
  state.participants = [createParticipant(), createParticipant(), createParticipant()];
  state.exclusions = [];
  state.sealedLinks = null;
  state.revealPayload = null;
  state.isRevealed = false;

  els.eventTitle.value = '';
  els.eventBudget.value = '';
  els.eventDate.value = '';
  els.eventNotes.value = '';
  els.bulkInput.value = '';
  els.bulkPanel.classList.add('hidden');
  els.resultsSection.classList.add('hidden');
  els.linksList.replaceChildren();
  showAlert(els.generateError, '');
  showAlert(els.feasibilityAlert, '');

  navigateToOrganizer();
  renderParticipants();
  renderPrivacyAudit(els.auditBackdrop);
  closeAuditDrawer();
}

// ============================================================================
// Event Wiring & Router
// ============================================================================

function route() {
  if (isRevealFragment(window.location.hash)) {
    enterRevealMode(window.location.hash);
  } else {
    els.revealView.classList.add('hidden');
    els.organizerView.classList.remove('hidden');
  }
}

function init() {
  // Event details inputs
  els.eventTitle.addEventListener('input', (e) => {
    state.eventTitle = e.target.value;
    invalidateGeneratedLinksIfDirty();
  });
  els.eventBudget.addEventListener('input', (e) => {
    state.budget = e.target.value;
    invalidateGeneratedLinksIfDirty();
  });
  els.eventDate.addEventListener('input', (e) => {
    state.eventDate = e.target.value;
    invalidateGeneratedLinksIfDirty();
  });
  els.eventNotes.addEventListener('input', (e) => {
    state.eventNotes = e.target.value;
    invalidateGeneratedLinksIfDirty();
  });

  // Participant controls
  els.btnAddParticipant.addEventListener('click', () => addParticipantRow(true));

  els.btnToggleBulk.addEventListener('click', () => {
    els.bulkPanel.classList.toggle('hidden');
    if (!els.bulkPanel.classList.contains('hidden')) {
      els.bulkInput.focus();
    }
  });

  els.btnBulkCancel.addEventListener('click', () => {
    els.bulkInput.value = '';
    els.bulkPanel.classList.add('hidden');
  });

  els.btnBulkApply.addEventListener('click', () => {
    const lines = els.bulkInput.value
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);

    if (lines.length === 0) return;

    const existingNamed = getNamedParticipants();
    const added = lines.map((line) => {
      const sepIdx = line.indexOf('—') !== -1 ? line.indexOf('—') : line.indexOf(' - ');
      if (sepIdx !== -1) {
        const sepLen = line.indexOf('—') !== -1 ? 1 : 3;
        return createParticipant(line.slice(0, sepIdx).trim(), line.slice(sepIdx + sepLen).trim());
      }
      return createParticipant(line, '');
    });

    state.participants = [...existingNamed, ...added];
    while (state.participants.length < 3) {
      state.participants.push(createParticipant());
    }

    els.bulkInput.value = '';
    els.bulkPanel.classList.add('hidden');
    invalidateGeneratedLinksIfDirty();
    renderParticipants();
  });

  // Exclusion controls
  els.btnExclusionDir.addEventListener('click', () => {
    state.exclusionMutual = !state.exclusionMutual;
    els.btnExclusionDir.textContent = state.exclusionMutual ? '↮ Mutual' : '↛ One-way';
    els.exclusionHint.textContent = state.exclusionMutual
      ? 'Mutual (↮): neither person can draw the other — ideal for partners or households.'
      : 'One-way (↛): Person A cannot draw Person B — ideal for avoiding last year’s match.';
  });

  els.btnAddExclusion.addEventListener('click', () => {
    const fromId = els.exclusionFrom.value;
    const toId = els.exclusionTo.value;
    if (!fromId || !toId || fromId === toId) {
      showAlert(els.feasibilityAlert, 'Choose two different participants to create an exclusion rule.');
      return;
    }

    const duplicate = state.exclusions.some(
      (ex) =>
        (ex.fromId === fromId && ex.toId === toId && ex.mutual === state.exclusionMutual) ||
        (ex.mutual && state.exclusionMutual && ex.fromId === toId && ex.toId === fromId)
    );
    if (duplicate) return;

    state.exclusions.push({
      id: `ex_${Date.now()}_${Math.random().toString(16).slice(2, 6)}`,
      fromId,
      toId,
      mutual: state.exclusionMutual,
    });

    els.exclusionFrom.value = '';
    els.exclusionTo.value = '';
    invalidateGeneratedLinksIfDirty();
    renderExclusions();
    updateFeasibilityPreview();
  });

  // Generate & results controls
  els.btnGenerate.addEventListener('click', handleGenerateDraw);
  els.btnRedraw.addEventListener('click', handleGenerateDraw);
  els.btnClearAll.addEventListener('click', wipeSessionMemory);

  // Reveal view controls
  els.btnBreakSeal.addEventListener('click', showRevealedMatch);
  els.btnHideMatch.addEventListener('click', hideRevealedMatch);
  els.btnCreateOwn.addEventListener('click', (e) => {
    e.preventDefault();
    navigateToOrganizer();
  });
  els.btnErrorCreateOwn.addEventListener('click', (e) => {
    e.preventDefault();
    navigateToOrganizer();
  });

  // Privacy Audit drawer controls
  els.btnOpenAudit.addEventListener('click', openAuditDrawer);
  els.btnFooterAudit.addEventListener('click', openAuditDrawer);
  els.btnCloseAudit.addEventListener('click', closeAuditDrawer);
  els.btnRefreshAudit.addEventListener('click', () => renderPrivacyAudit(els.auditBackdrop));
  els.btnWipeSession.addEventListener('click', wipeSessionMemory);
  els.auditBackdrop.addEventListener('click', (e) => {
    if (e.target === els.auditBackdrop) closeAuditDrawer();
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && !els.auditBackdrop.classList.contains('hidden')) {
      closeAuditDrawer();
    }
  });

  // Update top-bar live zero-network telemetry once resources settle
  window.addEventListener('load', () => {
    const report = renderPrivacyAudit(els.auditBackdrop);
    if (els.headerTelemetry) {
      els.headerTelemetry.textContent =
        report.externalResources.length === 0
          ? '0 external requests · zero storage'
          : `${report.externalResources.length} external requests detected`;
    }
  });

  window.addEventListener('hashchange', route);

  renderParticipants();
  route();
}

init();
