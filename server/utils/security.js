const crypto = require('crypto');
const AuditLog = require('../models/AuditLog');

const sha256 = (value) => crypto.createHash('sha256').update(value).digest('hex');

const canonicalize = (value) => {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }

  if (Array.isArray(value)) {
    return `[${value.map(canonicalize).join(',')}]`;
  }

  return `{${Object.keys(value)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${canonicalize(value[key])}`)
    .join(',')}}`;
};

const auditPayload = (entry) => ({
  actorUserId: entry.actorUserId ? String(entry.actorUserId) : null,
  eventType: entry.eventType,
  metadata: entry.metadata || {},
  resourceId: entry.resourceId ? String(entry.resourceId) : null,
  resourceType: entry.resourceType || null,
  timestamp: new Date(entry.timestamp).toISOString(),
});

const calculateAuditHash = (entry, previousHash) => sha256(`${canonicalize(auditPayload(entry))}${previousHash}`);

const appendAuditLog = async ({ eventType, actorUserId, resourceType, resourceId, metadata = {} }) => {
  const previous = await AuditLog.findOne().sort({ sequence: -1 });
  const previousHash = previous ? previous.currentHash : 'GENESIS';
  const sequence = previous ? previous.sequence + 1 : 1;
  const timestamp = new Date();
  const entry = {
    sequence,
    eventType,
    actorUserId,
    resourceType,
    resourceId,
    metadata,
    timestamp,
    previousHash,
  };
  const currentHash = calculateAuditHash(entry, previousHash);
  return AuditLog.create({ ...entry, currentHash });
};

const buildMerkleTree = (leaves) => {
  if (!leaves.length) return [];
  const tree = [leaves.map((leaf) => sha256(`leaf:${leaf}`))];
  while (tree[tree.length - 1].length > 1) {
    const level = tree[tree.length - 1];
    const next = [];
    for (let index = 0; index < level.length; index += 2) {
      const left = level[index];
      const right = level[index + 1] || left;
      next.push(sha256(`node:${left}:${right}`));
    }
    tree.push(next);
  }
  return tree;
};

const getMerkleProof = (tree, leafIndex) => {
  const proof = [];
  let index = leafIndex;
  for (let levelIndex = 0; levelIndex < tree.length - 1; levelIndex += 1) {
    const level = tree[levelIndex];
    const isRight = index % 2 === 1;
    const siblingIndex = isRight ? index - 1 : index + 1;
    proof.push({
      position: isRight ? 'left' : 'right',
      hash: level[siblingIndex] || level[index],
    });
    index = Math.floor(index / 2);
  }
  return proof;
};

const verifyMerkleProof = (leafHash, proof, root) => {
  let computed = sha256(`leaf:${leafHash}`);
  for (const step of proof) {
    computed = step.position === 'left'
      ? sha256(`node:${step.hash}:${computed}`)
      : sha256(`node:${computed}:${step.hash}`);
  }
  return computed === root;
};

const verifyAuditChain = async (startSequence = 1) => {
  const entries = await AuditLog.find({ sequence: { $gte: startSequence } }).sort({ sequence: 1 });
  const before = startSequence > 1 ? await AuditLog.findOne({ sequence: startSequence - 1 }) : null;
  let previousHash = before ? before.currentHash : 'GENESIS';

  for (const entry of entries) {
    if (entry.previousHash !== previousHash) {
      return {
        valid: false,
        checked: entries.length,
        firstInvalidRecord: entry._id,
        sequence: entry.sequence,
        expectedHash: previousHash,
        actualHash: entry.previousHash,
        reason: 'Previous hash does not match prior record',
      };
    }

    const expectedHash = calculateAuditHash(entry, previousHash);
    if (entry.currentHash !== expectedHash) {
      return {
        valid: false,
        checked: entries.length,
        firstInvalidRecord: entry._id,
        sequence: entry.sequence,
        expectedHash,
        actualHash: entry.currentHash,
        reason: 'Current hash is invalid',
      };
    }
    previousHash = entry.currentHash;
  }

  return { valid: true, checked: entries.length };
};

module.exports = {
  appendAuditLog,
  buildMerkleTree,
  canonicalize,
  getMerkleProof,
  sha256,
  verifyAuditChain,
  verifyMerkleProof,
};
