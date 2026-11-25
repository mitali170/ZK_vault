const express = require('express');
const bcrypt = require('bcryptjs');
const { body, param, validationResult } = require('express-validator');
const auth = require('../middleware/auth');
const Item = require('../models/Item');
const User = require('../models/User');
const Share = require('../models/Share');
const ProofOfExistence = require('../models/ProofOfExistence');
const AuditLog = require('../models/AuditLog');
const {
  appendAuditLog,
  buildMerkleTree,
  getMerkleProof,
  verifyAuditChain,
  verifyMerkleProof,
} = require('../utils/security');

const router = express.Router();
const MAX_ENCRYPTED_BYTES = 25 * 1024 * 1024;

const validate = (req, res, next) => {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(422).json({ errors: errors.array() });
  }
  next();
};

const isHexHash = (value) => /^[a-f0-9]{64}$/i.test(value || '');
const encryptedBytesFromBase64 = (value) => Math.ceil((value || '').length * 0.75);

const findAuthorizedItem = async (itemId, userId) => {
  const item = await Item.findOne({ _id: itemId, deletedAt: { $exists: false } });
  if (!item) return null;

  if (String(item.userId) === String(userId)) {
    return { item, accessType: 'owner', share: null };
  }

  const share = await Share.findOne({ itemId, recipientId: userId, revokedAt: { $exists: false } });
  if (share) {
    return { item, accessType: 'shared', share };
  }

  return null;
};

const publicItem = (item, accessType, share = null, proof = null) => ({
  _id: item._id,
  title: item.title,
  category: item.category,
  originalFileName: item.originalFileName,
  mimeType: item.mimeType,
  size: item.size,
  encryptedSize: item.encryptedSize,
  kind: item.kind,
  fileHash: item.fileHash,
  iv: item.iv,
  wrappedKey: share ? share.wrappedKey : item.wrappedKey,
  keyIv: share ? share.keyIv : item.keyIv,
  keySalt: share ? share.keySalt : item.keySalt,
  encryptedData: item.encryptedData,
  createdAt: item.createdAt,
  accessType,
  proof: proof ? {
    fileHash: proof.fileHash,
    merkleRoot: proof.merkleRoot,
    merkleProof: proof.merkleProof,
    leafIndex: proof.leafIndex,
    timestamp: proof.timestamp,
    timestampType: proof.timestampType,
  } : null,
});

const rebuildProofs = async () => {
  const proofs = await ProofOfExistence.find().sort({ timestamp: 1 });
  const tree = buildMerkleTree(proofs.map((proof) => proof.fileHash));
  const root = tree.length ? tree[tree.length - 1][0] : null;

  await Promise.all(proofs.map((proof, index) => {
    proof.leafIndex = index;
    proof.merkleRoot = root || proof.fileHash;
    proof.merkleProof = tree.length ? getMerkleProof(tree, index) : [];
    return proof.save();
  }));
};

router.post(
  '/',
  auth,
  body('title').trim().isLength({ min: 1, max: 160 }),
  body('category').trim().isLength({ min: 1, max: 80 }),
  body('encryptedData').isString().notEmpty(),
  body('iv').isString().notEmpty(),
  body('wrappedKey').isString().notEmpty(),
  body('keyIv').isString().notEmpty(),
  body('keySalt').isString().notEmpty(),
  body('fileHash').custom(isHexHash).withMessage('Valid SHA-256 file hash is required'),
  body('originalFileName').trim().isLength({ min: 1, max: 255 }),
  body('mimeType').optional().trim().isLength({ max: 120 }),
  body('size').isInt({ min: 1 }),
  body('encryptedSize').isInt({ min: 1, max: MAX_ENCRYPTED_BYTES }),
  body('kind').optional().isIn(['secret', 'file']),
  validate,
  async (req, res, next) => {
    try {
      const encryptedSize = encryptedBytesFromBase64(req.body.encryptedData);
      if (encryptedSize > MAX_ENCRYPTED_BYTES) {
        return res.status(413).json({ message: 'Encrypted payload is too large' });
      }

      const item = await Item.create({
        userId: req.user.id,
        title: req.body.title,
        category: req.body.category,
        encryptedData: req.body.encryptedData,
        iv: req.body.iv,
        wrappedKey: req.body.wrappedKey,
        keyIv: req.body.keyIv,
        keySalt: req.body.keySalt,
        fileHash: req.body.fileHash.toLowerCase(),
        originalFileName: req.body.originalFileName,
        mimeType: req.body.mimeType || 'application/octet-stream',
        size: req.body.size,
        encryptedSize,
        kind: req.body.kind || 'secret',
      });

      const proof = await ProofOfExistence.create({
        itemId: item._id,
        ownerId: req.user.id,
        fileHash: item.fileHash,
        merkleRoot: item.fileHash,
        merkleProof: [],
        leafIndex: 0,
        timestampType: 'application',
      });
      await rebuildProofs();
      const freshProof = await ProofOfExistence.findById(proof._id);

      await appendAuditLog({
        eventType: 'file_upload',
        actorUserId: req.user.id,
        resourceType: 'item',
        resourceId: item._id,
        metadata: { fileHash: item.fileHash, encryptedSize, proofId: String(proof._id) },
      });
      await appendAuditLog({
        eventType: 'proof_created',
        actorUserId: req.user.id,
        resourceType: 'proof',
        resourceId: proof._id,
        metadata: { itemId: String(item._id), timestampType: 'application' },
      });

      res.status(201).json(publicItem(item, 'owner', null, freshProof));
    } catch (err) {
      next(err);
    }
  }
);

router.get('/', auth, async (req, res, next) => {
  try {
    const owned = await Item.find({ userId: req.user.id, deletedAt: { $exists: false } }).sort({ createdAt: -1 });
    const proofs = await ProofOfExistence.find({ itemId: { $in: owned.map((item) => item._id) } });
    const proofByItem = new Map(proofs.map((proof) => [String(proof.itemId), proof]));
    res.json(owned.map((item) => publicItem(item, 'owner', null, proofByItem.get(String(item._id)))));
  } catch (err) {
    next(err);
  }
});

router.get('/shared', auth, async (req, res, next) => {
  try {
    const shares = await Share.find({ recipientId: req.user.id, revokedAt: { $exists: false } }).sort({ createdAt: -1 });
    const items = await Item.find({ _id: { $in: shares.map((share) => share.itemId) }, deletedAt: { $exists: false } });
    const proofs = await ProofOfExistence.find({ itemId: { $in: items.map((item) => item._id) } });
    const itemById = new Map(items.map((item) => [String(item._id), item]));
    const proofByItem = new Map(proofs.map((proof) => [String(proof.itemId), proof]));
    res.json(shares
      .map((share) => {
        const item = itemById.get(String(share.itemId));
        return item ? publicItem(item, 'shared', share, proofByItem.get(String(item._id))) : null;
      })
      .filter(Boolean));
  } catch (err) {
    next(err);
  }
});

router.get('/shares/owned', auth, async (req, res, next) => {
  try {
    const shares = await Share.find({ ownerId: req.user.id, revokedAt: { $exists: false } })
      .sort({ createdAt: -1 })
      .populate('itemId', 'title originalFileName deletedAt');

    res.json(shares
      .filter((share) => share.itemId && !share.itemId.deletedAt)
      .map((share) => ({
        _id: share._id,
        itemId: share.itemId._id,
        itemTitle: share.itemId.title,
        originalFileName: share.itemId.originalFileName,
        recipientEmail: share.recipientEmail,
        permission: share.permission,
        createdAt: share.createdAt,
      })));
  } catch (err) {
    next(err);
  }
});

router.get('/security/summary', auth, async (req, res, next) => {
  try {
    const [totalFiles, proofCount, shareCount, auditCount, auditStatus] = await Promise.all([
      Item.countDocuments({ userId: req.user.id, deletedAt: { $exists: false } }),
      ProofOfExistence.countDocuments({ ownerId: req.user.id }),
      Share.countDocuments({ ownerId: req.user.id, revokedAt: { $exists: false } }),
      AuditLog.countDocuments({ actorUserId: req.user.id }),
      verifyAuditChain(),
    ]);

    res.json({
      totalFiles,
      encryptedFiles: totalFiles,
      proofCount,
      activeShares: shareCount,
      auditCount,
      auditChain: auditStatus,
      timestampGuarantee: 'Application timestamp with Merkle root. No external timestamp authority is configured.',
    });
  } catch (err) {
    next(err);
  }
});

router.get('/audit', auth, async (req, res, next) => {
  try {
    const logs = await AuditLog.find({ actorUserId: req.user.id }).sort({ sequence: -1 }).limit(100);
    res.json(logs);
  } catch (err) {
    next(err);
  }
});

router.post('/audit/verify', auth, body('startSequence').optional().isInt({ min: 1 }), validate, async (req, res, next) => {
  try {
    const result = await verifyAuditChain(req.body.startSequence || 1);
    await appendAuditLog({
      eventType: result.valid ? 'audit_chain_verified' : 'audit_chain_failed',
      actorUserId: req.user.id,
      resourceType: 'audit',
      metadata: { checked: result.checked, firstInvalidRecord: result.firstInvalidRecord || null },
    });
    res.json(result);
  } catch (err) {
    next(err);
  }
});

router.get('/:id', auth, param('id').isMongoId(), validate, async (req, res, next) => {
  try {
    const access = await findAuthorizedItem(req.params.id, req.user.id);
    if (!access) {
      await appendAuditLog({
        eventType: 'failed_authorization',
        actorUserId: req.user.id,
        resourceType: 'item',
        resourceId: req.params.id,
        metadata: { action: 'read' },
      });
      return res.status(404).json({ message: 'Item not found' });
    }
    const proof = await ProofOfExistence.findOne({ itemId: access.item._id });
    res.json(publicItem(access.item, access.accessType, access.share, proof));
  } catch (err) {
    next(err);
  }
});

router.post('/:id/verify-proof', auth, param('id').isMongoId(), body('fileHash').custom(isHexHash), validate, async (req, res, next) => {
  try {
    const access = await findAuthorizedItem(req.params.id, req.user.id);
    if (!access) return res.status(404).json({ message: 'Item not found' });

    const proof = await ProofOfExistence.findOne({ itemId: access.item._id });
    if (!proof) return res.status(404).json({ message: 'Proof not found' });

    const hashMatches = proof.fileHash === req.body.fileHash.toLowerCase();
    const merkleValid = verifyMerkleProof(proof.fileHash, proof.merkleProof, proof.merkleRoot);
    const valid = hashMatches && merkleValid;

    await appendAuditLog({
      eventType: valid ? 'proof_verified' : 'failed_verification',
      actorUserId: req.user.id,
      resourceType: 'proof',
      resourceId: proof._id,
      metadata: { itemId: String(access.item._id), hashMatches, merkleValid },
    });

    res.json({
      valid,
      hashMatches,
      merkleValid,
      fileHash: proof.fileHash,
      submittedHash: req.body.fileHash.toLowerCase(),
      timestamp: proof.timestamp,
      timestampType: proof.timestampType,
      merkleRoot: proof.merkleRoot,
      merkleProof: proof.merkleProof,
    });
  } catch (err) {
    next(err);
  }
});

router.post(
  '/:id/authorize-download',
  auth,
  param('id').isMongoId(),
  body('password').isString().notEmpty().withMessage('Password is required'),
  validate,
  async (req, res, next) => {
    try {
      const access = await findAuthorizedItem(req.params.id, req.user.id);
      if (!access) {
        await appendAuditLog({
          eventType: 'failed_authorization',
          actorUserId: req.user.id,
          resourceType: 'item',
          resourceId: req.params.id,
          metadata: { action: 'download' },
        });
        return res.status(404).json({ message: 'Item not found' });
      }

      const user = await User.findById(req.user.id);
      if (!user || !bcrypt.compareSync(req.body.password, user.passwordHash)) {
        await appendAuditLog({
          eventType: 'failed_authorization',
          actorUserId: req.user.id,
          resourceType: 'item',
          resourceId: req.params.id,
          metadata: { action: 'download', reason: 'invalid_password' },
        });
        return res.status(401).json({ message: 'Invalid password' });
      }

      await appendAuditLog({
        eventType: 'file_download',
        actorUserId: req.user.id,
        resourceType: 'item',
        resourceId: access.item._id,
        metadata: { accessType: access.accessType },
      });

      res.json({ authorized: true });
    } catch (err) {
      next(err);
    }
  }
);

router.post(
  '/:id/share',
  auth,
  param('id').isMongoId(),
  body('recipientEmail').isEmail(),
  body('ownerPassword').isString().notEmpty().withMessage('Account password is required'),
  body('wrappedKey').isString().notEmpty(),
  body('keyIv').isString().notEmpty(),
  body('keySalt').isString().notEmpty(),
  validate,
  async (req, res, next) => {
    try {
      const item = await Item.findOne({ _id: req.params.id, userId: req.user.id, deletedAt: { $exists: false } });
      if (!item) return res.status(404).json({ message: 'Item not found' });

      const owner = await User.findById(req.user.id);
      if (!owner || !bcrypt.compareSync(req.body.ownerPassword, owner.passwordHash)) {
        await appendAuditLog({
          eventType: 'failed_authorization',
          actorUserId: req.user.id,
          resourceType: 'item',
          resourceId: req.params.id,
          metadata: { action: 'share', reason: 'invalid_password' },
        });
        return res.status(401).json({ message: 'Invalid password' });
      }

      const recipient = await User.findOne({ email: req.body.recipientEmail.toLowerCase() });
      if (!recipient) return res.status(404).json({ message: 'Recipient account not found' });
      if (String(recipient._id) === String(req.user.id)) {
        return res.status(400).json({ message: 'Cannot share a file with yourself' });
      }

      const share = await Share.findOneAndUpdate(
        { itemId: item._id, recipientId: recipient._id },
        {
          $set: {
            ownerId: req.user.id,
            recipientEmail: recipient.email,
            wrappedKey: req.body.wrappedKey,
            keyIv: req.body.keyIv,
            keySalt: req.body.keySalt,
            permission: 'read',
          },
          $unset: {
            revokedAt: '',
          },
        },
        { new: true, upsert: true, setDefaultsOnInsert: true }
      );

      await appendAuditLog({
        eventType: 'file_share',
        actorUserId: req.user.id,
        resourceType: 'item',
        resourceId: item._id,
        metadata: { recipientId: String(recipient._id), shareId: String(share._id) },
      });

      res.status(201).json({ message: 'Share created', shareId: share._id });
    } catch (err) {
      next(err);
    }
  }
);

router.delete('/:id/share/:shareId', auth, param('id').isMongoId(), param('shareId').isMongoId(), validate, async (req, res, next) => {
  try {
    const share = await Share.findOneAndUpdate(
      { _id: req.params.shareId, itemId: req.params.id, ownerId: req.user.id, revokedAt: { $exists: false } },
      { revokedAt: new Date() },
      { new: true }
    );
    if (!share) return res.status(404).json({ message: 'Share not found' });

    await appendAuditLog({
      eventType: 'access_revoked',
      actorUserId: req.user.id,
      resourceType: 'item',
      resourceId: req.params.id,
      metadata: { shareId: req.params.shareId },
    });

    res.json({ message: 'Access revoked' });
  } catch (err) {
    next(err);
  }
});

router.delete(
  '/:id',
  auth,
  param('id').isMongoId(),
  body('password').isString().notEmpty().withMessage('Password is required'),
  validate,
  async (req, res, next) => {
    try {
      const user = await User.findById(req.user.id);
      if (!user || !bcrypt.compareSync(req.body.password, user.passwordHash)) {
        await appendAuditLog({
          eventType: 'failed_authorization',
          actorUserId: req.user.id,
          resourceType: 'item',
          resourceId: req.params.id,
          metadata: { action: 'delete', reason: 'invalid_password' },
        });
        return res.status(401).json({ message: 'Invalid password' });
      }

      const item = await Item.findOneAndUpdate(
        { _id: req.params.id, userId: req.user.id, deletedAt: { $exists: false } },
        { deletedAt: new Date() },
        { new: true }
      );
      if (!item) return res.status(404).json({ message: 'Item not found' });

      await Share.updateMany({ itemId: item._id, revokedAt: { $exists: false } }, { revokedAt: new Date() });
      await appendAuditLog({
        eventType: 'file_deleted',
        actorUserId: req.user.id,
        resourceType: 'item',
        resourceId: item._id,
        metadata: { fileHash: item.fileHash },
      });
      res.json({ message: 'Item deleted' });
    } catch (err) {
      next(err);
    }
  }
);

module.exports = router;
