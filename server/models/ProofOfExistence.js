const mongoose = require('mongoose');

const proofOfExistenceSchema = new mongoose.Schema({
  itemId: { type: mongoose.Schema.Types.ObjectId, ref: 'Item', required: true, unique: true, index: true },
  ownerId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  fileHash: { type: String, required: true },
  merkleRoot: { type: String, required: true },
  merkleProof: [{
    position: { type: String, enum: ['left', 'right'], required: true },
    hash: { type: String, required: true },
  }],
  leafIndex: { type: Number, required: true },
  timestamp: { type: Date, default: Date.now },
  timestampType: { type: String, default: 'application' },
});

module.exports = mongoose.model('ProofOfExistence', proofOfExistenceSchema);
