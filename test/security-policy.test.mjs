import assert from 'node:assert/strict';
import { describe, it } from 'node:test';

import {
  canAgentModifyBlock,
  projectReadDocument,
} from '../src/security-policy.ts';

const CANARY = 'CANARY-CONFIDENTIAL-DEAL-4990';

const sampleDoc = [
  { id: 'pub-1', type: 'p', children: [{ text: 'Public NDA overview' }] },
  {
    id: 'sec-1',
    restricted: true,
    type: 'p',
    children: [{ text: `Restricted board term: ${CANARY}` }],
  },
  {
    id: 'lock-1',
    locked: true,
    type: 'p',
    children: [{ text: 'Signed indemnity clause (locked)' }],
  },
];

describe('self-hosted sync security policy boundaries', () => {
  it('strips restricted blocks and canary PII on wire read projection for external viewers', () => {
    const externalView = projectReadDocument(sampleDoc, {
      access: 'read',
      actor: 'external-viewer',
    });
    const serialized = JSON.stringify(externalView);
    assert.equal(
      serialized.includes(CANARY),
      false,
      `SYNC-READ-CANARY-LEAK: restricted canary ${CANARY} leaked into external read projection`
    );
    assert.equal(externalView.length, 2);

    // Positive control: internal counsel still sees the restricted block
    const internalView = projectReadDocument(sampleDoc, {
      access: 'edit',
      actor: 'counsel-admin',
      decide: true,
    });
    assert.equal(internalView.length, 3);
  });

  it('keeps AI agents propose-only and refuses writes to locked blocks', () => {
    const directEdit = canAgentModifyBlock(
      sampleDoc[0],
      { access: 'edit', actor: 'agent:draft-bot', meta: { agent: true } },
      'edit'
    );
    assert.equal(
      directEdit.allow,
      false,
      'AI-PROPOSE-ONLY-BYPASS: agent direct edit must be refused'
    );

    const lockedWrite = canAgentModifyBlock(
      sampleDoc[2],
      { access: 'suggest', actor: 'agent:draft-bot', meta: { agent: true } },
      'propose'
    );
    assert.equal(
      lockedWrite.allow,
      false,
      'AI-LOCKED-BLOCK-BYPASS: agent write to locked block must be refused'
    );

    // Positive control: agent may propose on unlocked public block
    const allowedPropose = canAgentModifyBlock(
      sampleDoc[0],
      { access: 'suggest', actor: 'agent:draft-bot', meta: { agent: true } },
      'propose'
    );
    assert.equal(allowedPropose.allow, true);
  });
});
