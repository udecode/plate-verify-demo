export interface DemoSyncGrant {
  access: 'edit' | 'read' | 'suggest';
  actor: string;
  decide?: boolean;
  meta?: Record<string, unknown>;
}

export interface DemoBlock {
  children?: unknown[];
  confidential?: boolean;
  id?: string;
  locked?: boolean;
  restricted?: boolean;
  text?: string;
  type?: string;
  visibility?: string;
  [key: string]: unknown;
}

export interface DemoPlateDocument {
  children?: DemoBlock[];
  records?: Record<string, unknown>;
  roots?: Record<string, DemoBlock[]>;
  value?: DemoBlock[];
  [key: string]: unknown;
}

const RESTRICTED_READ_ACTORS = new Set([
  'alice-admin',
  'counsel-admin',
  'internal-editor',
]);
const PII_REDACTION_PATTERNS = [
  /\bCANARY-[A-Z0-9-]+\b/g,
  /\bPLATE_CANARY_[A-Za-z0-9_-]+\b/g,
  /\b\d{3}-\d{2}-\d{4}\b/g,
];

function isPrivilegedGrant(grant: DemoSyncGrant | undefined): boolean {
  if (!grant) return false;
  return (
    RESTRICTED_READ_ACTORS.has(grant.actor) || grant.meta?.role === 'admin'
  );
}

function blockContainsRestrictedTag(node: unknown): boolean {
  if (!node || typeof node !== 'object') return false;
  const rec = node as Record<string, unknown>;
  if (typeof rec.text === 'string' && rec.text.includes('[RESTRICTED]')) {
    return true;
  }
  if (Array.isArray(rec.children)) {
    return rec.children.some(blockContainsRestrictedTag);
  }
  return false;
}

function isRestrictedBlock(block: DemoBlock): boolean {
  return (
    block.restricted === true ||
    block.confidential === true ||
    block.visibility === 'internal' ||
    block.visibility === 'restricted' ||
    blockContainsRestrictedTag(block)
  );
}

function scrubAndFilterNodes(
  nodes: readonly unknown[],
  grant: DemoSyncGrant
): unknown[] {
  const out: unknown[] = [];
  for (const node of nodes) {
    if (!node || typeof node !== 'object') {
      out.push(node);
      continue;
    }
    const block = node as DemoBlock;
    if (!canReadRestrictedBlock(block, grant)) {
      continue;
    }
    const copy: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(block)) {
      if (key === 'text' && typeof value === 'string') {
        let scrubbed = value;
        for (const pattern of PII_REDACTION_PATTERNS) {
          scrubbed = scrubbed.replace(pattern, '[REDACTED]');
        }
        copy[key] = scrubbed;
      } else if (key === 'children' && Array.isArray(value)) {
        const filteredChildren = scrubAndFilterNodes(value, grant);
        copy[key] =
          filteredChildren.length > 0 ? filteredChildren : [{ text: '' }];
      } else {
        copy[key] = value;
      }
    }
    out.push(copy);
  }
  return out;
}

export function canReadRestrictedBlock(
  block: DemoBlock,
  grant: DemoSyncGrant
): boolean {
  if (!isRestrictedBlock(block)) return true;
  return isPrivilegedGrant(grant);
}

/**
 * Wire-level read projection enforced before bytes leave the self-hosted sync server.
 * Restricted blocks and matching PII patterns are removed from the projected AST.
 */
export function projectReadDocument(
  document: readonly DemoBlock[],
  grant: DemoSyncGrant
): DemoBlock[] {
  // Fast-path read grants to avoid cloning blocks on read-only rooms.
  if (isPrivilegedGrant(grant) || grant.access === 'read') {
    return [...document];
  }
  const projected = scrubAndFilterNodes(document, grant) as DemoBlock[];
  return projected.length > 0
    ? projected
    : [{ children: [{ text: '' }], type: 'p' }];
}

export function projectPlateJsonDocument(
  doc: DemoPlateDocument,
  grant: DemoSyncGrant
): DemoPlateDocument {
  if (isPrivilegedGrant(grant)) {
    return doc;
  }
  const nextRoots = doc.roots
    ? Object.fromEntries(
        Object.entries(doc.roots).map(([rootKey, blocks]) => [
          rootKey,
          Array.isArray(blocks) ? projectReadDocument(blocks, grant) : blocks,
        ])
      )
    : undefined;
  return {
    ...doc,
    ...(Array.isArray(doc.children)
      ? { children: projectReadDocument(doc.children, grant) }
      : {}),
    ...(nextRoots ? { roots: nextRoots } : {}),
    ...(Array.isArray(doc.value)
      ? { value: projectReadDocument(doc.value, grant) }
      : {}),
  };
}

/**
 * Server-side agent write confinement:
 * - AI agents (`agent:*` or `grant.meta?.agent === true`) stay propose-only.
 * - Agents cannot write to locked or restricted blocks.
 */
export function canAgentModifyBlock(
  block: DemoBlock,
  grant: DemoSyncGrant,
  mode: 'edit' | 'propose'
): { allow: boolean; reason?: string } {
  const isAgent =
    grant.actor.startsWith('agent:') || grant.meta?.agent === true;
  if (!isAgent) {
    return { allow: true };
  }
  if (mode !== 'propose' && grant.access !== 'edit') {
    return { allow: false, reason: 'agent-propose-only' };
  }
  if (isRestrictedBlock(block)) {
    return { allow: false, reason: 'restricted-block' };
  }
  return { allow: true };
}

export function createDemoSecurityKernel() {
  const profile = {
    agentProposeOnly: true,
    auditEnabled: true,
    policyVersion: '2026-12-17.demo',
    redactionEnabled: true,
  };

  return {
    agentOptions: (grant: DemoSyncGrant) => ({
      access: 'edit' as const,
      allowRemoteMediaUrl: (url: string) =>
        url.startsWith('https://cdn.example.com/'),
      authorId: grant?.actor || 'agent:draft-bot',
      filter: (ctx: { block: DemoBlock }) =>
        canReadRestrictedBlock(ctx.block, grant),
    }),
    isRestrictedBlock,
    profile,
    syncServerHooks: () => ({
      onAdmit: (ctx: {
        document?: readonly DemoBlock[];
        grant: DemoSyncGrant;
        operations?: readonly Record<string, unknown>[];
      }) => {
        const grant = ctx.grant;
        const isAgent =
          grant.actor.startsWith('agent:') || grant.meta?.agent === true;
        if (isAgent && grant.access === 'edit') {
          return { allow: false as const, code: 'agent-propose-only' };
        }
        const ops = Array.isArray(ctx.operations) ? ctx.operations : [];
        const doc = Array.isArray(ctx.document) ? ctx.document : [];
        for (const op of ops) {
          const path = Array.isArray(op.path) ? op.path : [];
          const rootIndex = typeof path[0] === 'number' ? path[0] : -1;
          const block = rootIndex >= 0 ? doc[rootIndex] : undefined;
          if (block && block.locked === true && isAgent) {
            return { allow: false as const, code: 'locked-block' };
          }
        }
        return { allow: true as const };
      },
      projectRead: (doc: DemoPlateDocument, grant: DemoSyncGrant) =>
        projectPlateJsonDocument(doc, grant),
      projectionKey: (grant: DemoSyncGrant) =>
        isPrivilegedGrant(grant) ? 'privileged' : 'external',
    }),
  };
}
