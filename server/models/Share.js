const mongoose = require('mongoose');

const shareSchema = new mongoose.Schema({
  itemId: { type: mongoose.Schema.Types.ObjectId, ref: 'Item', required: true, index: true },
  ownerId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  recipientId: { type: mongoose.Schema.Types.ObjectId, ref: 'User', required: true, index: true },
  recipientEmail: { type: String, required: true, trim: true, lowercase: true },
  permission: { type: String, enum: ['read'], default: 'read' },
  wrappedKey: { type: String, required: true },
  keyIv: { type: String, required: true },
  keySalt: { type: String, required: true },
  revokedAt: { type: Date },
  createdAt: { type: Date, default: Date.now },
});

shareSchema.index({ itemId: 1, recipientId: 1 }, { unique: true });

module.exports = mongoose.model('Share', shareSchema);
